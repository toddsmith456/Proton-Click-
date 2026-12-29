"""The WireGuard UAPI client - exercised against a real unix socket.

A fake interface (a unix socket speaking the documented line protocol) plays the
part of wireguard-go, so framing, key encoding, error translation and the
statistics parser are all covered without needing root or a tun device.
"""

import base64
import os
import socket
import threading

import pytest

from protonvpn import wguapi
from protonvpn.x25519 import keypair

PRIVATE_KEY, PUBLIC_KEY = keypair()
PEER_KEY = keypair()[1]


class FakeInterface(threading.Thread):
    """Accepts one connection, records the request, replies with ``reply``."""

    def __init__(self, path, reply, on_request=None):
        super().__init__(daemon=True)
        self.path = path
        self.reply = reply
        self.request = b""
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(path)
        self._server.listen(1)
        self._on_request = on_request
        self.start()

    def run(self):
        try:
            conn, _ = self._server.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(2)
            buffer = b""
            while b"\n\n" not in buffer:
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buffer += chunk
            self.request = buffer
            if self._on_request:
                self._on_request(buffer)
            conn.sendall(self.reply)

    def stop(self):
        try:
            self._server.close()
        except OSError:
            pass


@pytest.fixture
def iface_path(tmp_path):
    return str(tmp_path / "proton0.sock")


def tunnel(**overrides):
    config = {
        "private_key": PRIVATE_KEY,
        "peer_public_key": PEER_KEY,
        "endpoint": "185.159.158.1:443",
        "allowed_ips": ["0.0.0.0/0", "::/0"],
        "listen_port": 51820,
        "persistent_keepalive": 25,
        "fwmark": 51820,
        "interface": "proton0",
    }
    config.update(overrides)
    return config


# -- request encoding -----------------------------------------------------

def test_set_request_encodes_keys_as_hex():
    payload = wguapi.build_set_request(tunnel()).decode()
    lines = payload.splitlines()
    assert lines[0] == "set=1"
    assert "private_key=" + base64.b64decode(PRIVATE_KEY).hex() in lines
    assert "public_key=" + base64.b64decode(PEER_KEY).hex() in lines
    assert payload.endswith("\n\n")


def test_set_request_includes_options():
    lines = wguapi.build_set_request(tunnel()).decode().splitlines()
    assert "listen_port=51820" in lines
    assert "fwmark=51820" in lines
    assert "replace_peers=true" in lines
    assert "replace_allowed_ips=true" in lines
    assert "endpoint=185.159.158.1:443" in lines
    assert "persistent_keepalive_interval=25" in lines
    assert lines.count("allowed_ip=0.0.0.0/0") == 1
    assert lines.count("allowed_ip=::/0") == 1


def test_set_request_requires_keys():
    with pytest.raises(ValueError):
        wguapi.build_set_request({"peer_public_key": PEER_KEY})
    with pytest.raises(ValueError):
        wguapi.build_set_request({"private_key": PRIVATE_KEY})


def test_set_request_rejects_malformed_keys():
    with pytest.raises(ValueError):
        wguapi.build_set_request(tunnel(private_key="not-a-key"))
    with pytest.raises(ValueError):
        wguapi.build_set_request(tunnel(peer_public_key=base64.b64encode(b"x").decode()))


# -- round trip -----------------------------------------------------------

def test_apply_set_success(iface_path):
    server = FakeInterface(iface_path, b"errno=0\n\n")
    wguapi.apply_set(tunnel(), path=iface_path)
    server.join(timeout=2)
    assert server.request.startswith(b"set=1\n")


def test_apply_set_reports_interface_error(iface_path):
    server = FakeInterface(iface_path, b"errno=22\n\n")
    with pytest.raises(wguapi.UapiError, match="invalid argument"):
        wguapi.apply_set(tunnel(), path=iface_path)
    server.join(timeout=2)


def test_apply_set_unknown_errno(iface_path):
    server = FakeInterface(iface_path, b"errno=1234\n\n")
    with pytest.raises(wguapi.UapiError, match="errno 1234"):
        wguapi.apply_set(tunnel(), path=iface_path)
    server.join(timeout=2)


def test_apply_set_without_socket(tmp_path):
    with pytest.raises(wguapi.UapiError, match="no WireGuard interface"):
        wguapi.apply_set(tunnel(), path=str(tmp_path / "missing.sock"))


def test_apply_set_sends_full_request(iface_path):
    seen = {}
    server = FakeInterface(iface_path, b"errno=0\n\n",
                           on_request=lambda buf: seen.update(payload=buf))
    wguapi.apply_set(tunnel(), path=iface_path)
    server.join(timeout=2)
    assert b"allowed_ip=::/0" in seen["payload"]


# -- statistics -----------------------------------------------------------

GET_REPLY = (
    b"private_key=" + base64.b64decode(PRIVATE_KEY).hex().encode() + b"\n"
    b"listen_port=51820\n"
    b"fwmark=51820\n"
    b"public_key=" + base64.b64decode(PEER_KEY).hex().encode() + b"\n"
    b"preshared_key=0000000000000000000000000000000000000000000000000000000000000000\n"
    b"endpoint=185.159.158.1:443\n"
    b"last_handshake_time_sec=1700000000\n"
    b"last_handshake_time_nsec=123\n"
    b"tx_bytes=2048\n"
    b"rx_bytes=1024\n"
    b"persistent_keepalive_interval=25\n"
    b"allowed_ip=0.0.0.0/0\n"
    b"allowed_ip=::/0\n"
    b"errno=0\n\n"
)


def test_fetch_config_parses_statistics(iface_path):
    server = FakeInterface(iface_path, GET_REPLY)
    config = wguapi.fetch_config(path=iface_path)
    server.join(timeout=2)
    assert config["listen_port"] == 51820
    assert config["latest_handshake"] == 1700000000
    assert config["tx_bytes"] == 2048
    assert config["rx_bytes"] == 1024
    assert config["peers"][0]["endpoint"] == "185.159.158.1:443"
    assert config["peers"][0]["allowed_ips"] == "0.0.0.0/0, ::/0"


def test_fetch_config_without_socket(tmp_path):
    with pytest.raises(wguapi.UapiError):
        wguapi.fetch_config(path=str(tmp_path / "nope.sock"))


def test_parse_get_response_without_handshake():
    reply = (b"private_key=" + b"00" * 32 + b"\nlisten_port=0\n"
             b"public_key=" + b"11" * 32 + b"\nlast_handshake_time_sec=0\n"
             b"tx_bytes=0\nrx_bytes=0\nerrno=0\n\n")
    config = wguapi.parse_get_response(reply.decode().splitlines())
    assert config["latest_handshake"] == 0
    assert config["rx_bytes"] == 0
    assert len(config["peers"]) == 1


def test_parse_get_response_ignores_empty_input():
    config = wguapi.parse_get_response([])
    assert config["peers"] == []
    assert config["latest_handshake"] == 0


def test_multiple_peers_are_summed():
    reply = (b"private_key=" + b"00" * 32 + b"\n"
             b"public_key=" + b"11" * 32 + b"\nrx_bytes=10\ntx_bytes=1\n"
             b"public_key=" + b"22" * 32 + b"\nrx_bytes=5\ntx_bytes=2\n"
             b"errno=0\n\n")
    config = wguapi.parse_get_response(reply.decode().splitlines())
    assert len(config["peers"]) == 2
    assert config["rx_bytes"] == 15
    assert config["tx_bytes"] == 3
