"""PyOtherSide bridge between the QML UI and :mod:`protonvpn.engine`.

Every slot returns immediately: real work happens on a worker thread and results
arrive as events (``status``, ``countries``, ``error``, ``capabilities``, ...).
That keeps a slow Proton API call or a sudo prompt from freezing the UI, which
on Ubuntu Touch also means the app keeps responding to the compositor's
liveness checks.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

try:  # pragma: no cover - supplied by the Ubuntu Touch runtime
    import pyotherside
except ImportError:  # pragma: no cover - allows the module to be imported in tests
    pyotherside = None

from protonvpn import APP_ID, APP_NAME, PROTON_APP_VERSION, __version__
from protonvpn.engine import ControllerError, State, VPNController
from protonvpn.store import Store
from protonvpn.transport import ApiError
from protonvpn.wireguard import parse_wireguard_conf

log = logging.getLogger("protonvpn.backend")


def emit(event: str, payload=None) -> None:
    """Send an event to QML (no-op when running outside Ubuntu Touch)."""
    if pyotherside is None:  # pragma: no cover
        log.debug("event %s: %s", event, payload)
        return
    pyotherside.send(event, payload)


def emit_json(event: str, payload) -> None:
    emit(event, json.dumps(payload))


class Backend:
    def __init__(self, controller: VPNController | None = None) -> None:
        self.store = Store()
        self.controller = controller or VPNController(store=self.store)
        self._lock = threading.Lock()
        self._busy = False
        self._tier = None

    # -- plumbing ----------------------------------------------------------

    def _background(self, name: str, function, *args, **kwargs) -> None:
        def run():
            with self._lock:
                if self._busy:
                    emit_json("error", {"message": "Please wait - still working",
                                        "kind": "busy"})
                    return
                self._busy = True
            try:
                function(*args, **kwargs)
            except ControllerError as exc:
                emit_json("error", {
                    "message": exc.message,
                    "kind": exc.kind,
                    "needs_password": exc.needs_password,
                    "needs_2fa": exc.needs_2fa,
                    "payload": exc.payload,
                })
                self._push_status()
            except ApiError as exc:
                emit_json("error", {"message": str(exc), "kind": "api"})
            except ValueError as exc:
                emit_json("error", {"message": str(exc), "kind": "input"})
            except Exception as exc:  # noqa: BLE001 - last line of defence
                log.error("unhandled error in %s: %s", name, traceback.format_exc())
                emit_json("error", {"message": "Unexpected error: %s" % exc,
                                    "kind": "internal"})
            finally:
                with self._lock:
                    self._busy = False

        thread = threading.Thread(target=run, name=name, daemon=True)
        thread.start()

    def _push_status(self) -> None:
        emit_json("status", self.controller.summary)

    # -- lifecycle ---------------------------------------------------------

    def init(self) -> None:
        """Called by QML once the UI is up."""
        emit_json("app_info", {
            "name": APP_NAME,
            "id": APP_ID,
            "version": __version__,
            "app_version": PROTON_APP_VERSION,
            "state": self.controller.state,
            "logged_in": self.controller.is_logged_in(),
            "username": self.store.get("username"),
            "settings": self.store.settings,
            "imported": self.controller.imported_profiles(),
        })
        self._push_status()

    def restore_session(self) -> None:
        def work():
            ok = self.controller.restore_session()
            emit_json("session", {"logged_in": ok,
                                  "username": self.store.get("username")})
            if ok:
                self.after_login()
        self._background("restore", work)

    def after_login(self) -> None:
        self._background("after_login", self._after_login_work)

    def _after_login_work(self) -> None:
        self.controller.fetch_servers()
        self._tier = self.controller.account_tier()
        emit_json("account", {"tier": self._tier,
                              "username": self.store.get("username")})
        self._push_countries()

    # -- account -----------------------------------------------------------

    def login(self, username, password, code="", uid="", access_token="") -> None:
        def work():
            self.controller.login(username, password, code or None,
                                  uid=uid or None, access_token=access_token or None)
            emit_json("login_ok", {"username": username})
            self._after_login_work()
        self._background("login", work)

    def login_2fa(self, code, uid, access_token) -> None:
        def work():
            self.controller.login(self.store.get("username"), "", code,
                                  uid=uid, access_token=access_token)
            emit_json("login_ok", {"username": self.store.get("username")})
            self._after_login_work()
        self._background("login_2fa", work)

    def logout(self) -> None:
        def work():
            self.controller.logout()
            emit_json("session", {"logged_in": False, "username": ""})
            self._push_status()
        self._background("logout", work)

    # -- servers -----------------------------------------------------------

    def refresh_servers(self) -> None:
        def work():
            result = self.controller.fetch_servers()
            emit_json("servers", result)
            self._tier = self.controller.account_tier()
            self._push_countries()
        self._background("refresh_servers", work)

    def _push_countries(self) -> None:
        tier = self._tier if self._tier is not None else 0
        emit_json("countries", self.controller.countries(max_tier=tier))

    def countries(self) -> None:
        self._background("countries", self._push_countries)

    # -- connection --------------------------------------------------------

    def connect(self, server_id="") -> None:
        def work():
            self._push_status()
            self.controller.connect(server_id or None)
            emit_json("connected", self.controller.summary)
            self._push_status()
        self._background("connect", work)

    def connect_imported(self, name) -> None:
        def work():
            self.controller.connect_imported(name)
            emit_json("connected", self.controller.summary)
            self._push_status()
        self._background("connect_imported", work)

    def disconnect(self) -> None:
        def work():
            self.controller.disconnect()
            self._push_status()
        self._background("disconnect", work)

    def reconnect(self) -> None:
        def work():
            self.controller.reconnect()
            self._push_status()
        self._background("reconnect", work)

    def poll(self) -> None:
        """Called from a QML timer; publishes tunnel statistics."""
        try:
            self._push_status()
        except Exception:  # noqa: BLE001 - polling must never break the UI
            log.debug("poll failed", exc_info=True)

    def poll_status(self) -> None:
        def work():
            self.controller.poll_status()
            self._push_status()
        if self._busy:
            return
        self._background("poll_status", work)

    # -- sudo --------------------------------------------------------------

    def set_password(self, password) -> None:
        self.controller.helper.set_password(password)
        emit_json("password", {"accepted": True})

    def forget_password(self) -> None:
        self.controller.helper.forget_password()
        emit_json("password", {"accepted": False})

    def probe(self) -> None:
        def work():
            capabilities = self.controller.probe_capabilities()
            emit_json("capabilities", capabilities)
        self._background("probe", work)

    # -- settings ----------------------------------------------------------

    def get_settings(self) -> None:
        emit_json("settings", self.store.settings)

    def update_settings(self, payload) -> None:
        try:
            values = json.loads(payload) if isinstance(payload, str) else dict(payload)
        except ValueError:
            emit_json("error", {"message": "bad settings payload", "kind": "input"})
            return
        allowed = {k: v for k, v in values.items() if k in self.store.settings}
        try:
            updated = self.store.update(**allowed)
        except KeyError as exc:
            emit_json("error", {"message": str(exc), "kind": "input"})
            return
        if "app_version" in allowed:
            # Applied to the next request without restarting the app.
            self.app_version_override(allowed["app_version"])
        emit_json("settings", updated)

    # -- imported profiles -------------------------------------------------

    def list_imported(self) -> None:
        emit_json("imported", self.controller.imported_profiles())

    def import_profile(self, name, text) -> None:
        def work():
            result = self.controller.import_profile(name, text)
            emit_json("imported", self.controller.imported_profiles())
            emit_json("import_ok", result)
        self._background("import_profile", work)

    def delete_imported_profile(self, name) -> None:
        self.store.delete_imported_profile(name)
        emit_json("imported", self.controller.imported_profiles())

    def read_file(self, path) -> None:
        """Load a .conf handed over by Content Hub or the file picker."""
        def work():
            if path.startswith("file://"):
                path_clean = path[7:]
            else:
                path_clean = path
            try:
                with open(path_clean, "r") as handle:
                    text = handle.read()
            except OSError as exc:
                emit_json("error", {"message": "cannot read that file: %s" % exc,
                                    "kind": "input"})
                return
            parse_wireguard_conf(text)  # validate before showing the dialog
            name = os.path.basename(path_clean).rsplit(".", 1)[0] or "imported"
            emit_json("import_ready", {"name": name, "text": text})
        self._background("read_file", work)

    # -- diagnostics -------------------------------------------------------

    def log_path(self) -> None:
        emit_json("log_path", {"path": self.store.log_path()})

    def app_version_override(self, version) -> None:
        self.store.update(app_version=version or "")
        self.controller.transport.app_version = version or PROTON_APP_VERSION
        emit_json("settings", self.store.settings)

    def quit(self) -> None:
        try:
            if self.controller.state == State.CONNECTED:
                self.controller.disconnect()
        finally:
            emit_json("quitting", {})


# --------------------------------------------------------------------------
# Module-level API
#
# PyOtherSide addresses functions by dotted path inside the imported module
# ("backend.login"), so the object API above is exposed as plain functions that
# delegate to a single instance.
# --------------------------------------------------------------------------

_instance: Backend | None = None


def singleton() -> Backend:
    global _instance
    if _instance is None:
        _instance = Backend()
    return _instance


def _reset_for_tests(controller=None) -> Backend:
    global _instance
    _instance = Backend(controller=controller)
    return _instance


def init():
    singleton().init()


def restore_session():
    singleton().restore_session()


def login(username, password, code="", uid="", access_token=""):
    singleton().login(username, password, code, uid, access_token)


def login_2fa(code, uid, access_token):
    singleton().login_2fa(code, uid, access_token)


def logout():
    singleton().logout()


def refresh_servers():
    singleton().refresh_servers()


def countries():
    singleton().countries()


def connect(server_id=""):
    singleton().connect(server_id)


def connect_imported(name):
    singleton().connect_imported(name)


def disconnect():
    singleton().disconnect()


def reconnect():
    singleton().reconnect()


def poll():
    singleton().poll()


def poll_status():
    singleton().poll_status()


def set_password(password):
    singleton().set_password(password)


def forget_password():
    singleton().forget_password()


def probe():
    singleton().probe()


def get_settings():
    singleton().get_settings()


def update_settings(payload):
    singleton().update_settings(payload)


def list_imported():
    singleton().list_imported()


def import_profile(name, text):
    singleton().import_profile(name, text)


def delete_imported_profile(name):
    singleton().delete_imported_profile(name)


def read_file(path):
    singleton().read_file(path)


def log_path():
    singleton().log_path()


def app_version_override(version):
    singleton().app_version_override(version)


def quit():
    singleton().quit()
