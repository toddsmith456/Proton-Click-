"""Store, the sudo helper wrapper and the VPN state machine.

The controller is exercised with a fake Proton client and a fake root helper, so
these tests describe the exact behaviour the UI relies on: what gets sent to the
tunnel, what state the user sees, and what happens when sudo says no.
"""

import json
import os
import stat

import pytest

from protonvpn import engine, privileged, store as store_mod
from protonvpn.api import Session
from protonvpn.privileged import (HelperError, HelperRunner, SudoPasswordRejected,
                                  SudoPasswordRequired)
from protonvpn.transport import InvalidCredentials, TwoFactorRequired, VersionRejected
from protonvpn.x25519 import keypair


# --------------------------------------------------------------------------
# Store
# --------------------------------------------------------------------------

def test_store_defaults_and_persistence(tmp_path):
    store = store_mod.Store(str(tmp_path))
    assert store.get("kill_switch") is True
    assert store.get("ipv6") is False
    store.update(kill_switch=False, port=51820)
    reopened = store_mod.Store(str(tmp_path))
    assert reopened.get("kill_switch") is False
    assert reopened.get("port") == 51820


def test_store_rejects_unknown_setting(tmp_path):
    store = store_mod.Store(str(tmp_path))
    with pytest.raises(KeyError):
        store.update(not_a_setting=1)


def test_store_files_are_private(tmp_path):
    store = store_mod.Store(str(tmp_path))
    store.update(username="user@proton.me")
    store.save_session(Session("uid", "access", "refresh"))
    for name in ("settings.json", "session.json"):
        mode = stat.S_IMODE(os.stat(os.path.join(str(tmp_path), name)).st_mode)
        assert mode == 0o600, name
    assert stat.S_IMODE(os.stat(str(tmp_path)).st_mode) == 0o700


def test_store_session_roundtrip_and_clear(tmp_path):
    store = store_mod.Store(str(tmp_path))
    assert store.load_session() is None
    store.save_session(Session("uid-1", "access-1", "refresh-1", ["vpn"]))
    loaded = store.load_session()
    assert loaded.uid == "uid-1" and loaded.scopes == ["vpn"]
    store.clear_session()
    assert store.load_session() is None


def test_store_server_cache(tmp_path):
    store = store_mod.Store(str(tmp_path))
    payload, fetched_at = store.load_servers()
    assert payload == [] and fetched_at == 0
    store.save_servers([{"Name": "CH#1"}])
    payload, fetched_at = store.load_servers()
    assert payload[0]["Name"] == "CH#1" and fetched_at > 0


def test_store_imported_profiles(tmp_path):
    store = store_mod.Store(str(tmp_path))
    path = store.save_imported_profile("my profile/../x", "content")
    assert os.path.exists(path)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert [p["name"] for p in store.list_imported_profiles()] == ["my_profile_.._x"]
    store.delete_imported_profile("my profile/../x")
    assert store.list_imported_profiles() == []


def test_corrupt_settings_do_not_crash(tmp_path):
    (tmp_path / "settings.json").write_text("{not json")
    store = store_mod.Store(str(tmp_path))
    assert store.get("kill_switch") is True


# --------------------------------------------------------------------------
# HelperRunner
# --------------------------------------------------------------------------

class FakeProcess:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class FakeSubprocess:
    def __init__(self, script=None):
        self.calls = []
        self.script = script or (lambda argv, data: FakeProcess(0, '{"ok": true}'))

    def __call__(self, argv, stdin_data=None, timeout=None):
        self.calls.append((list(argv), stdin_data))
        return self.script(argv, stdin_data)


def make_runner(tmp_path, script=None, installed=True):
    helper = tmp_path / "helper_root.py"
    if installed:
        helper.write_text("# helper\n")
        os.chmod(helper, 0o755)
    fake = FakeSubprocess(script)
    runner = HelperRunner(source_helper=str(tmp_path / "src_helper.py"),
                          install_dir="/tmp/does-not-matter",
                          installed_helper=str(helper), runner=fake,
                          require_root_owner=False)
    return runner, fake


def test_helper_refuses_untrusted_copy(tmp_path):
    helper = tmp_path / "helper_root.py"
    helper.write_text("# helper\n")
    os.chmod(helper, 0o777)          # world writable
    runner = HelperRunner(installed_helper=str(helper), runner=FakeSubprocess())
    if os.geteuid() == 0:
        pytest.skip("root owns everything, so the ownership check cannot fail")
    assert not runner.helper_is_trusted()


def test_helper_password_is_never_in_argv(tmp_path):
    def script(argv, data):
        if "-n" in argv:
            return FakeProcess(1, "", "sudo: a password is required")
        return FakeProcess(0, '{"ok": true}')

    runner, fake = make_runner(tmp_path, script)
    runner.set_password("secret-pin")
    runner.call("probe", {})
    # Two calls: the passwordless attempt, then the one that pipes the password.
    assert len(fake.calls) == 2
    for argv, _ in fake.calls:
        assert "secret-pin" not in " ".join(argv)
    argv, data = fake.calls[1]
    assert data.startswith(b"secret-pin\n")     # password goes over stdin
    assert b'{"ok": true}' not in data           # and the request is still on stdin
    assert argv[-2].endswith("helper_root.py") and argv[-1] == "probe"
    assert argv[0] == "/usr/bin/sudo"


def test_helper_prompts_for_password_when_sudo_has_no_ticket(tmp_path):
    def script(argv, data):
        if "-n" in argv:
            return FakeProcess(1, "", "sudo: a password is required")
        return FakeProcess(0, '{"ok": true}')

    runner, fake = make_runner(tmp_path, script)
    with pytest.raises(SudoPasswordRequired):
        runner.call("probe", {})
    runner.set_password("1234")
    assert runner.call("probe", {})["ok"] is True


def test_helper_detects_wrong_password(tmp_path):
    def script(argv, data):
        if "-n" in argv:
            return FakeProcess(1, "", "sudo: a password is required")
        return FakeProcess(1, "", "Sorry, try again.")

    runner, _ = make_runner(tmp_path, script)
    runner.set_password("wrong")
    with pytest.raises(SudoPasswordRejected):
        runner.call("probe", {})
    assert not runner.has_password()      # forgotten after a rejection


def test_helper_reports_errors_from_payload(tmp_path):
    runner, _ = make_runner(
        tmp_path, lambda argv, data: FakeProcess(1, '{"ok": false, "error": "no tun"}'))
    with pytest.raises(HelperError, match="no tun"):
        runner.call("up", {"config": {}})


def test_helper_rejects_unknown_action(tmp_path):
    runner, _ = make_runner(tmp_path)
    with pytest.raises(ValueError):
        runner.call("rm-rf", {})


def test_helper_handles_empty_output(tmp_path):
    runner, _ = make_runner(tmp_path, lambda argv, data: FakeProcess(0, ""))
    with pytest.raises(HelperError, match="no output"):
        runner.call("probe", {})


def test_helper_installs_when_missing(tmp_path):
    helper = tmp_path / "sys" / "helper_root.py"
    source = tmp_path / "src_helper.py"
    source.write_text("# helper\n")
    calls = []

    def script(argv, data, timeout=None):
        calls.append(argv)
        return FakeProcess(0, '{"ok": true}')

    runner = HelperRunner(source_helper=str(source), install_dir=str(tmp_path / "sys"),
                          installed_helper=str(helper), runner=script,
                          require_root_owner=False)
    helper.parent.mkdir(parents=True, exist_ok=True)
    helper.write_text("# helper\n")
    os.chmod(helper, 0o755)
    runner.call("probe", {})
    assert any("install" in " ".join(c) for c in calls)


# --------------------------------------------------------------------------
# VPNController
# --------------------------------------------------------------------------

class FakeClient:
    def __init__(self, servers=None, tier=2, fail_with=None):
        self.logicals_payload = servers or [
            {"Name": "CH#10", "EntryCountry": "CH", "ExitCountry": "CH",
             "City": "Zurich", "Tier": 2, "Features": 0, "Load": 20,
             "Score": 1.0, "Status": 1, "ID": "srv-ch",
             "Servers": [{"ID": "p1", "EntryIP": "185.159.158.1", "Status": 1,
                          "X25519PublicKey": keypair()[1],
                          "Domain": "node-ch.protonvpn.net"}]},
            {"Name": "US#1", "EntryCountry": "US", "ExitCountry": "US",
             "City": "New York", "Tier": 0, "Features": 0, "Load": 90,
             "Score": 9.0, "Status": 1, "ID": "srv-us",
             "Servers": [{"ID": "p2", "EntryIP": "1.2.3.4", "Status": 1,
                          "X25519PublicKey": keypair()[1],
                          "Domain": "node-us.protonvpn.net"}]},
        ]
        self.tier = tier
        self.fail_with = fail_with
        self.registered = []
        self.session = None

    def login(self, username, password, two_factor_code=None, uid=None,
              access_token=None):
        if self.fail_with:
            raise self.fail_with
        self.session = Session("uid", "access", "refresh", ["vpn"])
        return self.session

    def resume(self, session):
        self.session = session
        return session

    def logout(self):
        self.session = None

    def refresh(self):
        return self.session

    def vpn_info(self):
        return {"VPN": {"MaxTier": self.tier}}

    def logicals(self, secure_core=False, with_state=True):
        return self.logicals_payload

    def register_wireguard_key(self, public_key, mode="persistent", duration_minutes=240):
        self.registered.append(public_key)
        return {"Mode": "persistent"}

    @staticmethod
    def wireguard_addresses(certificate):
        return ("10.2.0.2", "10.2.0.1")


class FakeHelper:
    def __init__(self, fail_up=None, sudo_required=False):
        self.calls = []
        self.fail_up = fail_up
        self.sudo_required = sudo_required
        self.connected = False
        self._password = None

    def set_password(self, password):
        self._password = password or None

    def has_password(self):
        return bool(self._password)

    def forget_password(self):
        self._password = None

    def up(self, config, kill_switch=False, interface="proton0", ipv6=True):
        self.calls.append(("up", config, kill_switch, interface, ipv6))
        if self.sudo_required:
            raise SudoPasswordRequired("need password")
        if self.fail_up:
            raise HelperError(self.fail_up)
        self.connected = True
        return {"ok": True, "userspace": True, "kill_switch": kill_switch,
                "status": {"connected": True, "latest_handshake": 1700000000},
                "capabilities": {"kernel_wireguard": False, "userspace_wireguard": True}}

    def down(self, interface="proton0", ipv6=True):
        self.calls.append(("down", interface, ipv6))
        self.connected = False
        return {"ok": True, "status": {"connected": False}}

    def status(self, interface="proton0"):
        self.calls.append(("status", interface))
        return {"ok": True, "status": {"connected": self.connected,
                                       "latest_handshake": 1700000000,
                                       "rx_bytes": 10, "tx_bytes": 20}}

    def probe(self):
        self.calls.append(("probe",))
        return {"ok": True, "capabilities": {"kernel_wireguard": True}}


def make_controller(tmp_path, client=None, helper=None, **settings):
    store = store_mod.Store(str(tmp_path))
    if settings:
        store.update(**settings)
    store.save_session(Session("uid", "access", "refresh"))
    controller = engine.VPNController(store=store, client=FakeClient(),
                                      helper=FakeHelper())
    if client is not None:
        controller.client = client
    if helper is not None:
        controller.helper = helper
    controller.fetch_servers()
    return controller


def test_login_stores_session(tmp_path):
    store = store_mod.Store(str(tmp_path))
    controller = engine.VPNController(store=store, client=FakeClient(),
                                      helper=FakeHelper())
    result = controller.login("user@proton.me", "pw")
    assert result["uid"] == "uid"
    assert store.load_session().uid == "uid"
    assert store.get("username") == "user@proton.me"


@pytest.mark.parametrize("failure,kind", [
    (InvalidCredentials("bad", code=8002), "credentials"),
    (VersionRejected("too old", code=5003), "version"),
])
def test_login_errors_become_controller_errors(tmp_path, failure, kind):
    store = store_mod.Store(str(tmp_path))
    controller = engine.VPNController(store=store,
                                      client=FakeClient(fail_with=failure),
                                      helper=FakeHelper())
    with pytest.raises(engine.ControllerError) as info:
        controller.login("user", "pw")
    assert info.value.kind == kind


def test_login_two_factor_is_signalled(tmp_path):
    store = store_mod.Store(str(tmp_path))
    client = FakeClient(fail_with=TwoFactorRequired("2fa", uid="u", access_token="t"))
    controller = engine.VPNController(store=store, client=client,
                                      helper=FakeHelper())
    with pytest.raises(engine.ControllerError) as info:
        controller.login("user", "pw")
    assert info.value.needs_2fa
    assert info.value.payload["uid"] == "u"


def test_fetch_servers_and_countries(tmp_path):
    controller = make_controller(tmp_path)
    countries = controller.countries()
    assert [c["country_code"] for c in countries] == ["CH", "US"]
    assert countries[0]["flag"] == "🇨🇭"


def test_connect_uses_best_server_and_includes_dns(tmp_path):
    helper = FakeHelper()
    controller = make_controller(tmp_path, helper=helper)
    summary = controller.connect()
    assert summary["state"] == engine.State.CONNECTED
    assert summary["server"]["name"] == "CH#10"
    action, config, kill_switch, interface, ipv6 = helper.calls[-1]
    assert action == "up" and interface == "proton0"
    assert config["address"] == ["10.2.0.2/32"]
    assert config["dns"] == ["10.2.0.1"]
    assert "Endpoint = 185.159.158.1:443" in config["setconf"]
    assert "PrivateKey = " in config["setconf"]
    assert kill_switch is True


def test_connect_honours_settings(tmp_path):
    helper = FakeHelper()
    controller = make_controller(tmp_path, helper=helper, kill_switch=False,
                                 ipv6=True, port=51820)
    controller.connect()
    _, config, kill_switch, _, ipv6 = helper.calls[-1]
    assert kill_switch is False
    assert ipv6 is True
    assert config["endpoint_host"] == "185.159.158.1"


def test_connect_registers_a_key_once_and_reuses_it(tmp_path):
    client = FakeClient()
    controller = make_controller(tmp_path, client=client, helper=FakeHelper())
    controller.connect()
    controller.disconnect()
    controller.connect()
    assert len(client.registered) == 1


def test_free_tier_only_gets_free_servers(tmp_path):
    helper = FakeHelper()
    controller = make_controller(tmp_path, helper=helper,
                                 client=FakeClient(tier=0))
    controller.connect()
    assert helper.calls[-1][1]["setconf"]  # connected to US#1 (tier 0)
    assert controller.active_server["name"] == "US#1"


def test_connect_reports_sudo_requirement(tmp_path):
    controller = make_controller(tmp_path, helper=FakeHelper(sudo_required=True))
    with pytest.raises(engine.ControllerError) as info:
        controller.connect()
    assert info.value.needs_password
    assert controller.state == engine.State.ERROR


def test_connect_reports_helper_failure(tmp_path):
    controller = make_controller(tmp_path, helper=FakeHelper(fail_up="no tun device"))
    with pytest.raises(engine.ControllerError) as info:
        controller.connect()
    assert "no tun device" in str(info.value)
    assert controller.state == engine.State.ERROR


def test_connect_without_servers_explains_import(tmp_path):
    controller = make_controller(tmp_path)
    controller.store.save_servers([])
    controller.store.clear_session()
    with pytest.raises(engine.ControllerError):
        controller.connect()


def test_disconnect_tears_down_and_resets(tmp_path):
    helper = FakeHelper()
    controller = make_controller(tmp_path, helper=helper)
    controller.connect()
    summary = controller.disconnect()
    assert summary["state"] == engine.State.IDLE
    assert helper.calls[-1][0] == "down"
    assert controller.active_server is None


def test_poll_status_updates_bytes(tmp_path):
    controller = make_controller(tmp_path)
    controller.connect()
    summary = controller.poll_status()
    assert summary["state"] == engine.State.CONNECTED
    assert summary["stats"]["rx_bytes"] == 10


def test_poll_status_detects_dropped_tunnel(tmp_path):
    helper = FakeHelper()
    controller = make_controller(tmp_path, helper=helper)
    controller.connect()
    helper.connected = False
    summary = controller.poll_status()
    assert summary["state"] == engine.State.ERROR
    assert "went down" in summary["message"]


def test_imported_profile_connect(tmp_path):
    helper = FakeHelper()
    controller = make_controller(tmp_path, helper=helper)
    from protonvpn.x25519 import keypair as kp
    priv, pub = kp()
    conf = ("[Interface]\nPrivateKey = %s\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n\n"
            "[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\n"
            "Endpoint = 87.101.90.34:51820\n" % (priv, pub))
    controller.import_profile("nl-free", conf)
    summary = controller.connect_imported("nl-free")
    assert summary["state"] == engine.State.CONNECTED
    assert controller.active_server["name"] == "nl-free"
    assert "Endpoint = 87.101.90.34:51820" in helper.calls[-1][1]["setconf"]


def test_import_rejects_bad_configuration(tmp_path):
    controller = make_controller(tmp_path)
    with pytest.raises(ValueError):
        controller.import_profile("bad", "[Interface]\nPostUp = id\n")


def test_restore_session_failure_is_not_fatal(tmp_path):
    store = store_mod.Store(str(tmp_path))
    store.save_session(Session("uid", "access", "refresh"))

    class Expiring(FakeClient):
        def resume(self, session):
            raise InvalidCredentials("expired", code=401)

    controller = engine.VPNController(store=store, client=Expiring(),
                                      helper=FakeHelper())
    assert controller.restore_session() is False


def test_capabilities_are_recorded_after_connect(tmp_path):
    controller = make_controller(tmp_path)
    controller.connect()
    assert controller.capabilities["userspace_wireguard"] is True
