"""The VPN controller: the only module that knows about all the moving parts.

It owns the state machine the UI renders (idle -> preparing -> connecting ->
connected -> disconnecting -> error), talks to Proton, builds WireGuard
configurations, and drives the root helper.  It is deliberately synchronous: the
QML backend runs it in a worker thread, and tests call it directly.
"""

from __future__ import annotations

import base64
import logging
import time

from . import (
    PROTON_APP_VERSION,
    WIREGUARD_MTU,
    WIREGUARD_PORTS,
)
from .api import ProtonVPNClient, Session, ServerListError
from .privileged import HelperError, HelperRunner, SudoPasswordRejected, \
    SudoPasswordRequired
from .store import Store
from .transport import (
    ApiError,
    InvalidCredentials,
    RateLimited,
    SessionExpired,
    Transport,
    TwoFactorRequired,
    VersionRejected,
)
from .wireguard import (
    build_wireguard_config,
    group_by_country,
    parse_logicals,
    parse_wireguard_conf,
    pick_best_server,
)
from .x25519 import keypair

log = logging.getLogger(__name__)

__all__ = ["VPNController", "State", "ControllerError"]

DEFAULT_INTERFACE = "proton0"
KEY_REFRESH_SECONDS = 7 * 24 * 3600      # Proton keys are long lived
KEY_RETRY_SECONDS = 600


class ControllerError(RuntimeError):
    """A failure the UI should show verbatim."""

    def __init__(self, message: str, kind: str = "error", needs_password=False,
                 needs_2fa=False, payload=None) -> None:
        super().__init__(message)
        self.message = message
        self.kind = kind
        self.needs_password = needs_password
        self.needs_2fa = needs_2fa
        self.payload = payload or {}


class State:
    IDLE = "idle"
    PREPARING = "preparing"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    DISCONNECTING = "disconnecting"
    ERROR = "error"


class VPNController:
    def __init__(self, store: Store | None = None,
                 client: ProtonVPNClient | None = None,
                 helper: HelperRunner | None = None) -> None:
        self.store = store or Store()
        self.transport = Transport(
            app_version=(self.store.get("app_version")
                         or self.store.get("app_version_effective")
                         or PROTON_APP_VERSION))
        self.client = client or ProtonVPNClient(self.transport)
        self.helper = helper or HelperRunner()
        self.state: str = State.IDLE
        self.message: str = ""
        self.active_server: dict | None = None
        self.connected_at: int = 0
        self.stats: dict = {}
        self.capabilities: dict = {}
        self.summary: dict = {
            "state": State.IDLE, "message": "", "server": None,
            "tier": None, "stats": {}, "capabilities": {},
        }

    # -- notifications -----------------------------------------------------

    def _notify(self, **changes) -> dict:
        if "state" in changes:
            self.state = changes["state"]
        self.summary.update(changes)
        self.summary["state"] = self.state
        self.summary["message"] = self.message
        self.summary["stats"] = self.stats
        self.summary["capabilities"] = self.capabilities
        return dict(self.summary)

    def _set_state(self, state: str, message: str = "") -> dict:
        self.state = state
        self.message = message
        return self._notify()

    # -- account -----------------------------------------------------------

    def stored_session(self) -> Session | None:
        return self.store.load_session()

    def is_logged_in(self) -> bool:
        return self.store.load_session() is not None

    def restore_session(self) -> bool:
        """Try to resume a stored session; returns True if the API accepted it."""
        session = self.store.load_session()
        if not session:
            return False
        try:
            self.client.resume(session)
            self.store.save_session(self.client.session)
            self._remember_identity()
            return True
        except (ApiError, SessionExpired, VersionRejected) as exc:
            log.info("stored session no longer valid: %s", exc)
            return False

    def login(self, username: str, password: str, two_factor_code: str | None = None,
              uid: str | None = None, access_token: str | None = None) -> dict:
        try:
            session = self.client.login(username, password, two_factor_code,
                                        uid=uid, access_token=access_token)
        except TwoFactorRequired as exc:
            raise ControllerError(
                "Enter the two-factor code from your authenticator app",
                kind="2fa", needs_2fa=True,
                payload={"uid": exc.uid, "access_token": exc.access_token}) from None
        except InvalidCredentials as exc:
            raise ControllerError(str(exc), kind="credentials") from None
        except VersionRejected as exc:
            raise ControllerError(
                "%s. Proton periodically retires client versions: open Settings -> "
                "Advanced to enter a newer client version." % exc.message,
                kind="version") from None
        except RateLimited as exc:
            raise ControllerError(
                "Proton is rate limiting this device. Try again in %d seconds."
                % Transport.retry_after_seconds(exc.retry_after),
                kind="rate_limit") from None
        except ApiError as exc:
            raise ControllerError("Could not sign in: %s" % exc, kind="api") from None

        self.store.save_session(session)
        self.store.update(username=username)
        self._remember_identity()
        return {"uid": session.uid, "scopes": session.scopes}

    def _remember_identity(self) -> None:
        """Persist the client identity Proton accepted.

        Proton retires versions while the app is installed, so a click that
        starts up with a retired identity would re-negotiate on every launch.
        Storing the winner keeps sign-in to a single request next time.
        """
        accepted = getattr(self.transport, "accepted_version", None)
        if accepted and accepted != self.store.get("app_version_effective"):
            self.store.update(app_version_effective=accepted)

    def logout(self) -> dict:
        try:
            self.disconnect()
        except ControllerError:
            pass
        try:
            self.client.logout()
        except ApiError:
            pass
        self.store.clear_session()
        self._forget_wireguard_key()
        return {"ok": True}

    def account_tier(self) -> int:
        try:
            return int(self.client.vpn_info().get("VPN", {}).get("MaxTier") or 0)
        except ApiError:
            return 0

    # -- server list -------------------------------------------------------

    def fetch_servers(self) -> dict:
        if not self.is_logged_in():
            raise ControllerError("Sign in to load Proton's server list",
                                  kind="auth")
        try:
            payload = self.client.logicals(secure_core=bool(self.store.get("secure_core")))
        except (ApiError, ServerListError) as exc:
            cached, fetched_at = self.store.load_servers()
            if cached:
                return {"servers": len(parse_logicals(cached)), "cached": True,
                        "fetched_at": fetched_at,
                        "warning": "Showing the cached list: %s" % exc}
            raise ControllerError("Could not load the server list: %s" % exc,
                                  kind="api") from None
        self.store.save_servers(payload)
        return {"servers": len(parse_logicals(payload)), "cached": False,
                "fetched_at": int(time.time())}

    def _servers(self):
        payload, _ = self.store.load_servers()
        return parse_logicals(payload)

    def countries(self, max_tier: int | None = None) -> list:
        servers = self._servers()
        tier = self.account_tier() if max_tier is None else max_tier
        groups = group_by_country(servers, max_tier=tier)
        out = []
        for group in groups:
            out.append({
                "country_code": group["country_code"],
                "country": group["country"],
                "flag": group["flag"],
                "load": group["load"],
                "online_count": group["online_count"],
                "total_count": group["total_count"],
                "accessed": group["accessed"],
                "secure_core": group["secure_core"],
                "servers": [
                    s.to_dict() for s in group["servers"][:40]
                ],
            })
        return out

    def find_server(self, server_id: str):
        for server in self._servers():
            if server.id == server_id:
                return server
        return None

    # -- WireGuard key management -----------------------------------------

    def _key_path(self) -> str:
        return self.store.directory + "/wireguard-key.json"

    def _load_key(self) -> dict | None:
        import json
        try:
            with open(self._key_path()) as handle:
                return json.load(handle)
        except (OSError, ValueError):
            return None

    def _save_key(self, data: dict) -> None:
        import json, os
        path = self._key_path()
        with open(path, "w") as handle:
            json.dump(data, handle)
        os.chmod(path, 0o600)

    def _forget_wireguard_key(self) -> None:
        import os
        try:
            os.unlink(self._key_path())
        except OSError:
            pass

    def _wireguard_key(self, force_register: bool = False) -> dict:
        """Return our WireGuard key pair, registering it with Proton if needed."""
        cached = self._load_key()
        now = int(time.time())
        if cached and not force_register:
            age = now - int(cached.get("registered_at") or 0)
            if age < KEY_REFRESH_SECONDS:
                return cached

        if cached and cached.get("private_key"):
            private_key = cached["private_key"]
            public_key = cached["public_key"]
        else:
            private_key, public_key = keypair()

        try:
            certificate = self.client.register_wireguard_key(public_key)
        except SessionExpired:
            try:
                self.client.refresh()
                certificate = self.client.register_wireguard_key(public_key)
            except ApiError as exc:
                raise ControllerError(
                    "Could not activate the WireGuard key: %s" % exc,
                    kind="api") from None
        except ApiError as exc:
            raise ControllerError(
                "Could not activate the WireGuard key: %s" % exc, kind="api") from None

        ipv4, dns = self.client.wireguard_addresses(certificate)
        data = {
            "private_key": private_key,
            "public_key": public_key,
            "registered_at": now,
            "ipv4": ipv4,
            "dns": dns,
            "mode": certificate.get("Mode") or "",
        }
        self._save_key(data)
        return data

    # -- connection --------------------------------------------------------

    def _port(self) -> int:
        port = int(self.store.get("port") or 0)
        return port if port in WIREGUARD_PORTS else WIREGUARD_PORTS[0]

    def connect(self, server_id: str | None = None) -> dict:
        if self.state in (State.CONNECTING, State.CONNECTED):
            return self._notify()

        self._set_state(State.PREPARING, "Preparing")
        try:
            server = self.find_server(server_id) if server_id else None
            if server is None:
                tier = self.account_tier()
                server = pick_best_server(self._servers(), max_tier=tier)
            if server is None:
                raise ControllerError(
                    "No server is available for this account. Refresh the server "
                    "list, or import a configuration file from "
                    "account.protonvpn.com/downloads.", kind="no_server")

            key = self._wireguard_key()
            config = build_wireguard_config(
                key["private_key"], server,
                port=self._port(),
                dns=key.get("dns") or "10.2.0.1",
                mtu=WIREGUARD_MTU,
                ipv6=bool(self.store.get("ipv6")),
            )
            self._set_state(State.CONNECTING,
                            "Connecting to %s" % (server.name or server.country))

            payload = {
                "setconf": config.render_setconf(),
                "address": config.address,
                "dns": config.dns,
                "mtu": config.mtu,
                "endpoint_host": config.endpoint.rsplit(":", 1)[0],
                "tunnel": config.as_tunnel_dict(),
            }
            result = self.helper.up(payload,
                                    kill_switch=bool(self.store.get("kill_switch")),
                                    interface=DEFAULT_INTERFACE,
                                    ipv6=bool(self.store.get("ipv6")))
        except SudoPasswordRequired as exc:
            self._set_state(State.ERROR, str(exc))
            raise ControllerError(str(exc), kind="sudo", needs_password=True) from None
        except SudoPasswordRejected as exc:
            self._set_state(State.ERROR, str(exc))
            raise ControllerError(str(exc), kind="sudo", needs_password=True) from None
        except HelperError as exc:
            self._set_state(State.ERROR, str(exc))
            raise ControllerError(str(exc), kind="helper",
                                  payload=exc.payload) from None
        except ControllerError:
            raise
        except Exception as exc:  # noqa: BLE001 - shown to the user, not a crash
            self._set_state(State.ERROR, str(exc))
            raise ControllerError("Could not connect: %s" % exc,
                                  kind="internal") from None

        self.capabilities = result.get("capabilities") or {}
        self.stats = result.get("status") or {}
        self.active_server = {
            "id": server.id, "name": server.name, "country": server.country,
            "country_code": server.country_code, "flag": server.flag,
            "city": server.city, "endpoint": config.endpoint,
        }
        self.connected_at = int(time.time())
        self.store.update(last_server_id=server.id, last_server_name=server.name)
        return self._notify(
            state=State.CONNECTED, message="Connected to %s" % server.name,
            server=self.active_server, userspace=bool(result.get("userspace")),
            kill_switch=bool(result.get("kill_switch")),
        )

    def connect_imported(self, name: str) -> dict:
        """Connect using a configuration file imported from Proton's website."""
        path = None
        for profile in self.store.list_imported_profiles():
            if profile["name"] == name:
                path = profile["path"]
        if not path:
            raise ControllerError("No imported profile called %r" % name)
        with open(path) as handle:
            config = parse_wireguard_conf(handle.read())

        self._set_state(State.CONNECTING, "Connecting with %s" % name)
        try:
            result = self.helper.up(
                {"setconf": config.render_setconf(), "address": config.address,
                 "dns": config.dns, "mtu": config.mtu,
                 "endpoint_host": config.endpoint.rsplit(":", 1)[0],
                 "tunnel": config.as_tunnel_dict()},
                kill_switch=bool(self.store.get("kill_switch")),
                interface=DEFAULT_INTERFACE,
                ipv6=bool(self.store.get("ipv6")))
        except (SudoPasswordRequired, SudoPasswordRejected) as exc:
            self._set_state(State.ERROR, str(exc))
            raise ControllerError(str(exc), kind="sudo", needs_password=True) from None
        except HelperError as exc:
            self._set_state(State.ERROR, str(exc))
            raise ControllerError(str(exc), kind="helper", payload=exc.payload) from None

        self.capabilities = result.get("capabilities") or {}
        self.stats = result.get("status") or {}
        self.connected_at = int(time.time())
        self.active_server = {"id": "imported:" + name, "name": name,
                              "country": "Imported profile", "country_code": "",
                              "flag": "", "city": "",
                              "endpoint": config.endpoint}
        return self._notify(state=State.CONNECTED,
                            message="Connected with %s" % name,
                            server=self.active_server)

    def disconnect(self) -> dict:
        if self.state not in (State.CONNECTED, State.ERROR, State.CONNECTING):
            return self._notify()
        self._set_state(State.DISCONNECTING, "Disconnecting")
        try:
            self.helper.down(interface=DEFAULT_INTERFACE,
                             ipv6=bool(self.store.get("ipv6")))
        except (SudoPasswordRequired, SudoPasswordRejected) as exc:
            self._set_state(State.ERROR, str(exc))
            raise ControllerError(str(exc), kind="sudo", needs_password=True) from None
        except HelperError as exc:
            # A failed teardown still means "not connected" from the user's view.
            self.connected_at = 0
            self.active_server = None
            self._set_state(State.IDLE, "Disconnected (%s)" % exc)
            return self._notify()
        self.connected_at = 0
        self.active_server = None
        self.stats = {}
        return self._set_state(State.IDLE, "Disconnected")

    def reconnect(self) -> dict:
        server_id = (self.active_server or {}).get("id")
        self.disconnect()
        return self.connect(server_id)

    # -- status ------------------------------------------------------------

    def poll_status(self) -> dict:
        if self.state not in (State.CONNECTED, State.CONNECTING):
            return self._notify()
        try:
            payload = self.helper.status(interface=DEFAULT_INTERFACE)
        except (HelperError, SudoPasswordRequired, SudoPasswordRejected) as exc:
            self._set_state(State.ERROR, "Lost contact with the tunnel: %s" % exc)
            return self._notify()
        status = payload.get("status") or {}
        self.stats = status
        self.capabilities = payload.get("capabilities") or self.capabilities
        if not status.get("connected"):
            self.state = State.ERROR
            self.message = "The tunnel went down"
            return self._notify()
        handshake = int(status.get("latest_handshake") or 0)
        if handshake:
            self.state = State.CONNECTED
            self.message = "Connected"
            if not self.connected_at:
                self.connected_at = handshake
        return self._notify()

    def probe_capabilities(self) -> dict:
        try:
            payload = self.helper.probe()
        except (SudoPasswordRequired, SudoPasswordRejected) as exc:
            raise ControllerError(str(exc), kind="sudo", needs_password=True) from None
        except HelperError as exc:
            raise ControllerError(str(exc), kind="helper") from None
        self.capabilities = payload.get("capabilities") or {}
        return self.capabilities

    def imported_profiles(self) -> list:
        return self.store.list_imported_profiles()

    def import_profile(self, name: str, text: str) -> dict:
        config = parse_wireguard_conf(text)
        path = self.store.save_imported_profile(name, config.render_conf())
        return {"name": name, "path": path}
