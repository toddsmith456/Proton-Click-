"""The PyOtherSide bridge: event names, threading and error surfacing.

PyOtherSide does not exist off-device, so a fake is installed in ``sys.modules``
before the backend is imported.  What is checked here is exactly the contract the
QML depends on: which events fire, and that nothing blocks the caller.
"""

import json
import sys
import time
import types

import pytest


class FakePyOtherSide(types.ModuleType):
    def __init__(self):
        super().__init__("pyotherside")
        self.events = []

    def send(self, event, payload=None):
        self.events.append((event, payload))

    def named(self, name):
        return [payload for event, payload in self.events if event == name]

    def wait_for(self, name, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.named(name):
                return self.named(name)[-1]
            time.sleep(0.01)
        raise AssertionError("event %r never arrived (saw %s)"
                            % (name, [e for e, _ in self.events]))


def _purge():
    """Drop cached modules so every test sees one consistent set of classes.

    Without this, the fakes imported by one test can end up being instances of a
    *different* ``protonvpn.privileged.SudoPasswordRequired`` than the engine
    under test, which silently defeats the exception mapping.
    """
    for name in [m for m in list(sys.modules)
                 if m in ("backend", "test_controller")
                 or m.startswith("protonvpn")]:
        del sys.modules[name]


@pytest.fixture
def backend_env(tmp_path, monkeypatch):
    monkeypatch.setenv("PROTONVPN_DATA_DIR", str(tmp_path))
    fake = FakePyOtherSide()
    monkeypatch.setitem(sys.modules, "pyotherside", fake)
    sys.path.insert(0, "src")
    _purge()
    import backend  # noqa: WPS433 - imported after the fake is installed
    yield backend, fake
    _purge()


def make_fakes(backend_module):
    """Wire a fake controller into the backend singleton."""
    from test_controller import FakeClient, FakeHelper
    from protonvpn import engine, store as store_mod
    from protonvpn.api import Session

    store = store_mod.Store()
    store.save_session(Session("uid", "access", "refresh"))
    controller = engine.VPNController(store=store, client=FakeClient(),
                                      helper=FakeHelper())
    controller.fetch_servers()
    return backend_module._reset_for_tests(controller)


def test_init_reports_app_info(backend_env):
    backend, fake = backend_env
    backend.init()
    info = json.loads(fake.wait_for("app_info"))
    assert info["id"] == "protonvpn.ut"
    assert info["logged_in"] is False
    assert "settings" in info


def test_login_and_server_refresh_emit_events(backend_env):
    backend, fake = backend_env
    make_fakes(backend)
    backend.login("user@proton.me", "password")
    assert json.loads(fake.wait_for("login_ok"))["username"] == "user@proton.me"
    countries = json.loads(fake.wait_for("countries"))
    assert countries[0]["country_code"] == "CH"


def test_connect_emits_connected_status(backend_env):
    backend, fake = backend_env
    make_fakes(backend)
    backend.connect("srv-ch")
    connected = json.loads(fake.wait_for("connected"))
    assert connected["state"] == "connected"
    assert connected["server"]["name"] == "CH#10"


def test_connect_error_is_surfaced_with_kind(backend_env):
    backend, fake = backend_env
    instance = make_fakes(backend)
    from protonvpn.privileged import SudoPasswordRequired

    instance.controller.helper.sudo_required = True
    backend.connect("srv-ch")
    error = json.loads(fake.wait_for("error"))
    assert error["kind"] == "sudo"
    assert error["needs_password"] is True


def test_settings_update_roundtrip(backend_env):
    backend, fake = backend_env
    make_fakes(backend)
    backend.update_settings(json.dumps({"kill_switch": False, "ipv6": True}))
    settings = json.loads(fake.wait_for("settings"))
    assert settings["kill_switch"] is False
    assert settings["ipv6"] is True


def test_settings_reject_unknown_keys(backend_env):
    backend, fake = backend_env
    make_fakes(backend)
    backend.update_settings(json.dumps({"rm_rf": True}))
    # Unknown keys are dropped rather than raising; nothing is persisted.
    assert backend.singleton().store.get("kill_switch") is True


def test_app_version_override_applies_to_transport(backend_env):
    backend, fake = backend_env
    instance = make_fakes(backend)
    backend.app_version_override("9.9.9")
    assert instance.controller.transport.app_version == "9.9.9"
    assert instance.controller.transport.appversion_header == "linux-vpn-gui@9.9.9"


def test_import_profile_validates_and_lists(backend_env):
    backend, fake = backend_env
    make_fakes(backend)
    from protonvpn.x25519 import keypair
    priv, pub = keypair()
    conf = ("[Interface]\nPrivateKey = %s\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n\n"
            "[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\n"
            "Endpoint = 87.101.90.34:51820\n" % (priv, pub))
    backend.import_profile("nl", conf)
    imported = json.loads(fake.wait_for("imported"))
    assert imported[0]["name"] == "nl"


def test_import_rejects_hook_directives(backend_env):
    backend, fake = backend_env
    make_fakes(backend)
    backend.import_profile("evil", "[Interface]\nPostUp = rm -rf /\n")
    error = json.loads(fake.wait_for("error"))
    assert "unsupported directive" in error["message"]


def test_read_file_emits_import_ready(backend_env, tmp_path):
    backend, fake = backend_env
    make_fakes(backend)
    from protonvpn.x25519 import keypair
    priv, pub = keypair()
    path = tmp_path / "my-tunnel.conf"
    path.write_text("[Interface]\nPrivateKey = %s\nAddress = 10.2.0.2/32\n\n"
                    "[Peer]\nPublicKey = %s\nEndpoint = 1.2.3.4:443\n"
                    % (priv, pub))
    backend.read_file("file://" + str(path))
    ready = json.loads(fake.wait_for("import_ready"))
    assert ready["name"] == "my-tunnel"
    assert "PrivateKey" in ready["text"]


def test_read_file_reports_missing_file(backend_env):
    backend, fake = backend_env
    make_fakes(backend)
    backend.read_file("/nonexistent/file.conf")
    error = json.loads(fake.wait_for("error"))
    assert "cannot read" in error["message"]


def test_password_slots_toggle_state(backend_env):
    backend, fake = backend_env
    instance = make_fakes(backend)
    backend.set_password("1234")
    assert instance.controller.helper.has_password()
    backend.forget_password()
    assert not instance.controller.helper.has_password()


def test_poll_is_synchronous_and_never_raises(backend_env):
    backend, fake = backend_env
    make_fakes(backend)
    backend.poll()
    assert fake.named("status")
