"""HTTP transport for Proton's REST API.

Everything goes through :class:`Transport` so that the failure modes that matter
on a phone - no network, captive portal, Proton blocking the API host, session
expiry - are classified in one place and can be shown to the user as an
actionable message instead of a stack trace.

The transport deliberately does not use ``requests`` (not available on Ubuntu
Touch) and pins nothing beyond the system CA store: Proton rotates its API
hosts' certificates regularly and a hard-coded pin would brick the app.  The
hosts tried are Proton's own documented API hosts.
"""

from __future__ import annotations

import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import (PROTON_APP_FAMILY, PROTON_APP_VERSION, PROTON_APP_VERSION_FALLBACKS,
               PROTON_API_HOSTS)

__all__ = [
    "Transport",
    "ApiError",
    "NetworkError",
    "RateLimited",
    "InvalidCredentials",
    "TwoFactorRequired",
    "HumanVerificationRequired",
    "SessionExpired",
    "VersionRejected",
    "DEFAULT_TIMEOUT",
]

DEFAULT_TIMEOUT = 30

# Proton error codes worth distinguishing (from proton-core's exception map).
CODE_INVALID_CREDENTIALS = 8002
CODE_TWO_FACTOR = 8003
CODE_HUMAN_VERIFICATION = 9001
CODE_INVALID_TOKEN = 401
CODE_APP_VERSION_BAD = 5002
CODE_APP_VERSION_UNSUPPORTED = 5003
CODE_RATE_LIMITED = 429
CODE_ACCOUNT_DELETED = 10003

_HRV_HEADER = "x-pm-human-verification-token"
_HRV_TYPE_HEADER = "x-pm-human-verification-token-type"


class ApiError(Exception):
    """An error reported by Proton's API (or a malformed response)."""

    def __init__(self, message: str, code: int | None = None,
                 http_status: int | None = None, details=None,
                 headers=None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.http_status = http_status
        self.details = details or {}
        self.headers = headers or {}

    def __str__(self) -> str:
        if self.code is not None:
            return "%s (code %s)" % (self.message, self.code)
        return self.message


class NetworkError(ApiError):
    """The request never reached Proton (no route, DNS, TLS, timeout)."""


class RateLimited(ApiError):
    """Proton asked us to slow down."""

    def __init__(self, message, retry_after=None, **kwargs) -> None:
        super().__init__(message, **kwargs)
        self.retry_after = retry_after


class InvalidCredentials(ApiError):
    """Wrong account name or password."""


class TwoFactorRequired(ApiError):
    """The account has 2FA enabled; the client must supply a TOTP code."""

    def __init__(self, message, uid=None, access_token=None, **kwargs) -> None:
        super().__init__(message, **kwargs)
        self.uid = uid
        self.access_token = access_token


class HumanVerificationRequired(ApiError):
    """Proton wants an interactive captcha/verification completed in a browser."""


class SessionExpired(ApiError):
    """The access token is no longer valid and refresh did not help."""


class VersionRejected(ApiError):
    """Proton refuses this client version (``Code`` 5002 / 5003)."""


class Transport:
    """Talks to Proton's API, with host fallback and error classification."""

    def __init__(self, hosts=None, app_version: str = PROTON_APP_VERSION,
                 app_family: str = PROTON_APP_FAMILY, timeout: int = DEFAULT_TIMEOUT,
                 opener=None, app_fallbacks=None) -> None:
        self.hosts = list(hosts or PROTON_API_HOSTS)
        self.app_version = app_version
        self.app_family = app_family
        self.timeout = timeout
        self._opener = opener
        self._preferred_host = None
        #: Identities to try if Proton retires ``app_version`` mid-flight.  An
        #: explicit user override clears this: then only that value is used.
        self.app_fallbacks = (list(PROTON_APP_VERSION_FALLBACKS)
                              if app_fallbacks is None else list(app_fallbacks))
        #: The identity Proton actually accepted, if it differs from the one
        #: this build started with.  ``None`` until a request succeeds.
        self.accepted_version: str | None = None
        self.uid: str | None = None
        self.access_token: str | None = None
        self.refresh_token: str | None = None

    # -- identity ----------------------------------------------------------

    @property
    def appversion_header(self) -> str:
        # A value containing '@' is a complete header already, which is how the
        # fallback identities in PROTON_APP_VERSION_FALLBACKS are expressed.
        if "@" in self.app_version:
            return self.app_version
        return "%s@%s" % (self.app_family, self.app_version)

    @property
    def version_number(self) -> str:
        return self.app_version.rsplit("@", 1)[-1]

    def user_agent(self) -> str:
        return "ProtonVPN/%s (Linux; Ubuntu Touch)" % self.version_number

    def _base_headers(self) -> dict:
        return {
            "x-pm-appversion": self.appversion_header,
            "x-pm-apiversion": "4",
            "Accept": "application/vnd.protonmail.v1+json",
            "Content-Type": "application/json",
            "User-Agent": self.user_agent(),
        }

    def _auth_headers(self) -> dict:
        headers = {}
        if self.uid:
            headers["x-pm-uid"] = self.uid
        if self.access_token:
            headers["Authorization"] = "Bearer " + self.access_token
        return headers

    # -- plumbing ----------------------------------------------------------

    def _build_opener(self):
        if self._opener is not None:
            return self._opener
        context = ssl.create_default_context()
        return urllib.request.build_opener(urllib.request.HTTPSHandler(context=context))

    def _hosts_in_order(self):
        if self._preferred_host:
            yield self._preferred_host
        for host in self.hosts:
            if host != self._preferred_host:
                yield host

    def request(self, path: str, method: str = "GET", json_data=None,
                params: dict | None = None, authenticated: bool = True,
                extra_headers: dict | None = None, raw: bool = False,
                timeout: int | None = None):
        """Perform one API request, negotiating the client identity if needed.

        Proton retires client versions without notice (``Code`` 5003).  Rather
        than fail with "update your app" - which the user cannot do for a click
        without a rebuild - walk the configured identities once and keep the one
        that is accepted.  An explicit version in Settings disables this, so the
        user always gets exactly what they asked for.
        """
        candidates = [self.app_version]
        for fallback in self.app_fallbacks:
            if fallback not in candidates:
                candidates.append(fallback)
        rejected: VersionRejected | None = None
        original = self.app_version
        for index, candidate in enumerate(candidates):
            self.app_version = candidate
            try:
                response = self._request_once(path, method, json_data, params,
                                             authenticated, extra_headers, raw,
                                             timeout)
            except VersionRejected as exc:
                rejected = exc
                continue
            except ApiError:
                self.app_version = original if index == 0 else candidate
                raise
            self.accepted_version = candidate
            return response
        self.app_version = candidates[-1]
        if rejected is not None:
            raise rejected
        raise NetworkError("no Proton API host could be reached")

    def _request_once(self, path: str, method: str, json_data, params,
                      authenticated: bool, extra_headers, raw, timeout):
        last_error: ApiError | None = None
        for host in self._hosts_in_order():
            url = host + path
            if params:
                url += "?" + urllib.parse.urlencode(params)
            headers = self._base_headers()
            if authenticated:
                headers.update(self._auth_headers())
            if extra_headers:
                headers.update(extra_headers)
            body = None
            if json_data is not None:
                body = json.dumps(json_data).encode()
            request = urllib.request.Request(url, data=body, headers=headers,
                                             method=method)
            try:
                with self._build_opener().open(
                        request, timeout=timeout or self.timeout) as response:
                    payload = response.read()
                    self._preferred_host = host
            except urllib.error.HTTPError as exc:
                payload = exc.read()
                parsed = self._parse(payload)
                error = self._error_for(parsed, exc.code, dict(exc.headers or {}))
                # A 5xx is worth retrying on another host; a 4xx is our answer.
                if exc.code >= 500:
                    last_error = error
                    continue
                raise error
            except (urllib.error.URLError, socket.timeout, ssl.SSLError,
                    ConnectionError, OSError) as exc:
                last_error = NetworkError(
                    "cannot reach %s: %s" % (urllib.parse.urlparse(host).netloc,
                                             getattr(exc, "reason", exc)))
                continue

            self._preferred_host = host
            if raw:
                return payload
            parsed = self._parse(payload)
            code = parsed.get("Code")
            if code in (1000, 1001, None) and parsed.get("Code") != 0:
                return parsed
            error = self._error_for(parsed, 200, {})
            if isinstance(error, ApiError) and parsed.get("Code") in (1000, 1001):
                return parsed
            raise error
        if last_error is not None:
            raise last_error
        raise NetworkError("no Proton API host could be reached")

    @staticmethod
    def _parse(payload: bytes) -> dict:
        if not payload:
            return {}
        try:
            return json.loads(payload.decode("utf-8", "replace"))
        except ValueError:
            return {}

    def _error_for(self, parsed: dict, http_status: int, headers: dict) -> ApiError:
        code = parsed.get("Code")
        message = parsed.get("Error") or parsed.get("Message") or \
            "HTTP %s from Proton" % http_status
        details = parsed.get("Details") or {}

        if code == CODE_INVALID_CREDENTIALS:
            return InvalidCredentials(message, code=code, http_status=http_status,
                                      details=details)
        if code == CODE_TWO_FACTOR:
            return TwoFactorRequired(message, code=code, http_status=http_status,
                                     details=details, uid=details.get("UID"),
                                     access_token=details.get("AccessToken"))
        if code in (CODE_HUMAN_VERIFICATION, 8021, 8023) or parsed.get("HumanVerificationToken"):
            return HumanVerificationRequired(
                message or "Proton requires a human verification",
                code=code, http_status=http_status, details=details)
        if code in (CODE_APP_VERSION_BAD, CODE_APP_VERSION_UNSUPPORTED):
            return VersionRejected(
                "%s - set a newer client version in Settings" % message,
                code=code, http_status=http_status, details=details)
        if code == CODE_RATE_LIMITED or http_status == 429:
            retry_after = headers.get("Retry-After") or headers.get("retry-after")
            return RateLimited(message, retry_after=retry_after, code=code,
                               http_status=http_status, details=details)
        if code == CODE_INVALID_TOKEN or (http_status in (401, 403) and code):
            return SessionExpired(message, code=code, http_status=http_status,
                                  details=details)
        if http_status >= 500:
            return NetworkError(message, code=code, http_status=http_status,
                                details=details)
        return ApiError(message, code=code, http_status=http_status, details=details)

    # -- session state -----------------------------------------------------

    def set_session(self, uid: str | None, access_token: str | None,
                    refresh_token: str | None) -> None:
        self.uid = uid
        self.access_token = access_token
        self.refresh_token = refresh_token

    def clear_session(self) -> None:
        self.uid = None
        self.access_token = None
        self.refresh_token = None

    @staticmethod
    def retry_after_seconds(value) -> float:
        try:
            return max(0.0, float(value))
        except (TypeError, ValueError):
            return 5.0


def utc_timestamp() -> int:
    return int(time.time())
