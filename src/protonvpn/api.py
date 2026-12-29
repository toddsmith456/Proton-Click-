"""Proton VPN API client: login, account info, server list, WireGuard keys.

Endpoint paths and payload shapes follow Proton's own Python client
(``python-proton-core`` / ``python-proton-vpn-api-core``), which is the only
public description of the API that is known to be current:

* ``POST /auth/info``  - SRP parameters for a username
* ``POST /auth``       - SRP proof exchange, returns UID/AccessToken/RefreshToken
* ``POST /auth/2fa``   - TOTP code for accounts with 2FA
* ``POST /auth/refresh`` - refresh an access token
* ``GET  /vpn/v2``     - VPN account status, tier and OpenVPN credentials
* ``GET  /vpn/v2/logicals`` - the server list
* ``POST /vpn/v1/certificate`` - register the client's WireGuard public key
"""

from __future__ import annotations

import base64
import logging

from . import PROTON_APP_VERSION, WIREGUARD_DNS_IPV4, WIREGUARD_CLIENT_IPV4
from .srp import (ModulusUnverified, SRPClient, SRPError, SRPSessionMismatch,
                  parse_modulus)
from .transport import (
    ApiError,
    InvalidCredentials,
    SessionExpired,
    Transport,
    TwoFactorRequired,
    VersionRejected,
)

log = logging.getLogger(__name__)

__all__ = ["ProtonVPNClient", "Session", "ServerListError"]


class ServerListError(ApiError):
    """The server list could not be fetched or understood."""


class Session:
    """An authenticated Proton session."""

    def __init__(self, uid: str, access_token: str, refresh_token: str,
                 scopes=None, app_version: str = PROTON_APP_VERSION) -> None:
        self.uid = uid
        self.access_token = access_token
        self.refresh_token = refresh_token
        self.scopes = list(scopes or [])
        self.app_version = app_version

    def as_dict(self) -> dict:
        return {
            "uid": self.uid,
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "scopes": self.scopes,
            "app_version": self.app_version,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Session":
        return cls(
            uid=data.get("uid", ""),
            access_token=data.get("access_token", ""),
            refresh_token=data.get("refresh_token", ""),
            scopes=data.get("scopes") or [],
            app_version=data.get("app_version") or PROTON_APP_VERSION,
        )

    def __repr__(self) -> str:  # never print tokens
        return "Session(uid=%s..., scopes=%s)" % (self.uid[:6], self.scopes)


class ProtonVPNClient:
    """High-level Proton API client used by the app backend."""

    LOGICALS_V2 = "/vpn/v2/logicals"
    LOGICALS_V1 = "/vpn/v1/logicals"
    CERTIFICATE = "/vpn/v1/certificate"
    CLIENT_CONFIG = "/vpn/v2/clientconfig"

    def __init__(self, transport: Transport | None = None) -> None:
        self.transport = transport or Transport()
        self.session: Session | None = None

    # -- authentication ----------------------------------------------------

    def login(self, username: str, password: str, two_factor_code: str | None = None,
              uid: str | None = None, access_token: str | None = None) -> Session:
        """Authenticate with SRP.  Raises on failure with a typed exception."""
        username = (username or "").strip()
        if not username:
            raise ValueError("empty username")
        if two_factor_code:
            # Completing a 2FA challenge does not need the password again.
            return self._complete_two_factor(two_factor_code, uid, access_token)
        if not password:
            raise ValueError("empty password")

        info = self.transport.request(
            "/auth/info", method="POST", json_data={"Username": username},
            authenticated=False,
        )
        modulus = info.get("Modulus")
        if not modulus:
            raise ApiError("Proton did not return SRP parameters (server said: %s)"
                           % info.get("Error", "no error message"))
        try:
            modulus = parse_modulus(modulus)
        except ModulusUnverified as exc:
            raise ApiError(str(exc), code=None) from None
        except SRPError as exc:
            raise ApiError("Proton's login parameters were unusable: %s" % exc) from None
        version = int(info.get("Version") or 4)

        srp = SRPClient(password, modulus, version=version)
        proof = srp.process_challenge(info.get("ServerEphemeral", ""), info.get("Salt", ""))

        payload = {
            "Username": username,
            "ClientEphemeral": srp.client_ephemeral(),
            "ClientProof": proof,
            "SRPSession": info.get("SRPSession", ""),
        }
        try:
            auth = self.transport.request("/auth", method="POST", json_data=payload,
                                          authenticated=False)
        except TwoFactorRequired as exc:
            raise self._two_factor_exception(exc, auth_payload=None) from None
        except ApiError as exc:
            if exc.code == 8002:
                raise InvalidCredentials("Incorrect username or password",
                                         code=exc.code) from None
            raise

        server_proof = auth.get("ServerProof")
        if not server_proof:
            details = auth.get("Details") or {}
            if auth.get("2FA") and (auth.get("2FA") or {}).get("Enabled"):
                raise self._two_factor_exception(None, auth_payload=auth)
            raise SRPSessionMismatch(
                "Proton did not prove the session (no ServerProof in the response); "
                "details: %s" % (details or auth.get("Code")))
        try:
            srp.verify_server_proof(server_proof)
        except SRPSessionMismatch as exc:
            raise SRPSessionMismatch(str(exc)) from None
        except SRPError as exc:
            raise ApiError("SRP error: %s" % exc) from None

        return self._adopt_session(auth)

    def _two_factor_exception(self, exc: TwoFactorRequired | None,
                              auth_payload: dict | None) -> TwoFactorRequired:
        details = dict((exc.details if exc else {}) or {})
        payload = auth_payload or {}
        uid = details.get("UID") or payload.get("UID")
        token = details.get("AccessToken") or payload.get("AccessToken")
        return TwoFactorRequired(
            "Two-factor authentication is enabled for this account",
            uid=uid, access_token=token,
        )

    def _complete_two_factor(self, code: str, uid: str | None,
                             access_token: str | None) -> Session:
        if not (uid and access_token):
            raise TwoFactorRequired(
                "Sign in again: the two-factor challenge expired", uid=uid,
                access_token=access_token)
        self.transport.set_session(uid, access_token, None)
        try:
            payload = self.transport.request(
                "/auth/2fa", method="POST", json_data={"TwoFactorCode": code.strip()})
        except InvalidCredentials:
            raise
        except ApiError as exc:
            if exc.code in (8002, 8021):
                raise InvalidCredentials("That two-factor code was not accepted",
                                         code=exc.code) from None
            raise
        if not payload.get("AccessToken"):
            raise TwoFactorRequired("That two-factor code was not accepted",
                                    uid=uid, access_token=access_token)
        return self._adopt_session(payload)

    def _adopt_session(self, payload: dict) -> Session:
        uid = payload.get("UID") or self.transport.uid
        access = payload.get("AccessToken")
        refresh = payload.get("RefreshToken")
        if not (uid and access and refresh):
            raise ApiError("Proton's login response was incomplete "
                           "(UID/AccessToken/RefreshToken missing)")
        self.session = Session(uid, access, refresh, payload.get("Scopes"),
                               app_version=self.transport.app_version)
        self.transport.set_session(uid, access, refresh)
        return self.session

    def resume(self, session: Session) -> Session:
        """Install a stored session and try to refresh it."""
        self.session = session
        self.transport.app_version = session.app_version or PROTON_APP_VERSION
        self.transport.set_session(session.uid, session.access_token,
                                   session.refresh_token)
        self.refresh()
        return self.session

    def refresh(self) -> Session:
        if not self.session:
            raise SessionExpired("not logged in")
        payload = self.transport.request(
            "/auth/refresh", method="POST",
            json_data={
                "ResponseType": "token",
                "GrantType": "refresh_token",
                "RefreshToken": self.session.refresh_token,
                "RedirectURI": "http://protonmail.ch",
            },
        )
        access = payload.get("AccessToken")
        refresh = payload.get("RefreshToken")
        if not access:
            raise SessionExpired("could not refresh the Proton session; sign in again")
        self.session.access_token = access
        self.session.refresh_token = refresh or self.session.refresh_token
        if payload.get("Scopes"):
            self.session.scopes = list(payload["Scopes"])
        self.transport.set_session(self.session.uid, access,
                                   self.session.refresh_token)
        return self.session

    def logout(self) -> None:
        try:
            self.transport.request("/auth/v4/sessions/current", method="DELETE")
        except ApiError:
            pass
        self.transport.clear_session()
        self.session = None

    # -- account -----------------------------------------------------------

    def vpn_info(self) -> dict:
        """``/vpn/v2``: tier, max connections, OpenVPN credentials, warnings."""
        return self.transport.request("/vpn/v2")

    def max_tier(self) -> int:
        return int(self.vpn_info().get("VPN", {}).get("MaxTier") or 0)

    # -- servers -----------------------------------------------------------

    def logicals(self, secure_core: bool = False, with_state: bool = True) -> list:
        """Return the raw logical server list."""
        params = {"SecureCoreFilter": "all" if secure_core else "false",
                  "WithState": "true" if with_state else "false"}
        last_error = None
        for path in (self.LOGICALS_V2, self.LOGICALS_V1):
            try:
                payload = self.transport.request(path, params=params)
            except ApiError as exc:
                last_error = exc
                continue
            servers = payload.get("LogicalServers")
            if servers is not None:
                return servers
            last_error = ServerListError("server list response had no LogicalServers")
        raise last_error or ServerListError("could not fetch the server list")

    def client_config(self) -> dict:
        try:
            return self.transport.request(self.CLIENT_CONFIG)
        except ApiError as exc:
            log.info("clientconfig unavailable: %s", exc)
            return {}

    def register_wireguard_key(self, public_key_b64: str,
                               mode: str | None = "persistent",
                               duration_minutes: int = 240) -> dict:
        """Register our WireGuard public key with Proton.

        Proton's own clients ask the API to authorise the key they are about to
        use; the endpoint is ``/vpn/v1/certificate``.  Two request shapes are in
        circulation (``Mode`` for persistent keys, and ``Duration`` for the
        short-lived form); both are tried so that a change on Proton's side
        degrades into a clear error instead of a silent failure.
        """
        attempts = []
        if mode:
            attempts.append({"ClientPublicKey": public_key_b64, "Mode": mode,
                             "Duration": "%d min" % duration_minutes})
        attempts.append({"ClientPublicKey": public_key_b64,
                         "Duration": "%d min" % duration_minutes})

        last_error = None
        for body in attempts:
            try:
                return self.transport.request(self.CERTIFICATE, method="POST",
                                              json_data=body)
            except ApiError as exc:
                last_error = exc
                log.info("certificate attempt failed (%s): %s", body, exc)
        raise last_error or ApiError("could not register the WireGuard key")

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def wireguard_addresses(certificate: dict | None) -> tuple[str, str]:
        """Return (ipv4, dns) for the tunnel, from the certificate or defaults."""
        certificate = certificate or {}
        for key in ("Device", "device"):
            device = certificate.get(key)
            if isinstance(device, dict):
                ipv4 = device.get("IPv4Address") or device.get("IPv4")
                dns = device.get("DNS") or []
                if ipv4:
                    return (ipv4.split("/")[0],
                            dns[0] if dns else WIREGUARD_DNS_IPV4)
        ipv4 = certificate.get("IPv4") or certificate.get("ClientIP")
        dns = certificate.get("DNS") or []
        if ipv4:
            return (ipv4.split("/")[0], dns[0] if dns else WIREGUARD_DNS_IPV4)
        return WIREGUARD_CLIENT_IPV4, WIREGUARD_DNS_IPV4

    @staticmethod
    def b64_key(raw: bytes) -> str:
        return base64.b64encode(raw).decode()
