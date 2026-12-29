"""WireGuard's userspace configuration protocol (UAPI).

``wireguard-go`` - the userspace implementation this app ships for devices whose
kernel predates WireGuard - exposes a tiny line protocol on a unix socket at
``/var/run/wireguard/<iface>.sock``.  Talking to it directly means the app needs
no ``wg`` binary at all: the same code configures the tunnel and reads peer
statistics, on a device where ``wireguard-tools`` is not installed.

Protocol (see ``wg(8)``, "UAPI"):

    request   set=1\\n<key>=<value>\\n...\\n\\n
    response  errno=0\\n\\n          (or errno=<n>\\n\\n on failure)

Keys are hex, addresses are CIDR, ports are decimal.
"""

from __future__ import annotations

import base64
import binascii
import os
import socket

__all__ = [
    "socket_path",
    "build_set_request",
    "build_get_request",
    "parse_get_response",
    "apply_set",
    "fetch_config",
    "UapiError",
]

SOCKET_DIR = "/var/run/wireguard"
DEFAULT_TIMEOUT = 10


class UapiError(RuntimeError):
    """The userspace interface rejected a request or could not be reached."""


def socket_path(interface: str, directory: str = SOCKET_DIR) -> str:
    return os.path.join(directory, "%s.sock" % interface)


def _key_to_hex(key_b64: str, field: str) -> str:
    try:
        raw = base64.b64decode(key_b64, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("%s is not valid base64" % field)
    if len(raw) != 32:
        raise ValueError("%s must be 32 bytes" % field)
    return raw.hex()


def build_set_request(config: dict) -> bytes:
    """Render a ``set=1`` request from the app's tunnel configuration dict.

    ``config`` uses the same shape as :class:`protonvpn.netplan.TunnelPlan`
    inputs: private_key (base64), listen_port, fwmark, peer_public_key (base64),
    endpoint, allowed_ips (list of CIDR strings), persistent_keepalive,
    preshared_key (base64, optional).
    """
    private_key = config.get("private_key")
    if not private_key:
        raise ValueError("private_key is required")
    lines = ["set=1"]

    lines.append("private_key=" + _key_to_hex(private_key, "private_key"))
    if config.get("listen_port"):
        lines.append("listen_port=%d" % int(config["listen_port"]))
    if config.get("fwmark"):
        lines.append("fwmark=%d" % int(config["fwmark"]))
    lines.append("replace_peers=true")

    peer_key = config.get("peer_public_key")
    if not peer_key:
        raise ValueError("peer_public_key is required")
    lines.append("public_key=" + _key_to_hex(peer_key, "peer_public_key"))
    if config.get("preshared_key"):
        lines.append("preshared_key=" +
                     _key_to_hex(config["preshared_key"], "preshared_key"))
    if config.get("endpoint"):
        lines.append("endpoint=%s" % config["endpoint"])
    if config.get("persistent_keepalive"):
        lines.append("persistent_keepalive_interval=%d"
                     % int(config["persistent_keepalive"]))
    lines.append("replace_allowed_ips=true")
    for allowed in config.get("allowed_ips") or []:
        lines.append("allowed_ip=%s" % allowed)

    return ("\n".join(lines) + "\n\n").encode()


def build_get_request() -> bytes:
    return b"get=1\n\n"


def _read_response(sock, timeout: float = DEFAULT_TIMEOUT) -> list:
    """Read until the terminating blank line."""
    sock.settimeout(timeout)
    chunks = []
    buffer = b""
    while b"\n\n" not in buffer:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            raise UapiError("the WireGuard interface did not answer in time")
        if not chunk:
            break
        buffer += chunk
        chunks.append(chunk)
    return buffer.decode("utf-8", "replace").splitlines()


def _errno_of(lines: list) -> int:
    for line in lines:
        if line.startswith("errno="):
            try:
                return int(line.split("=", 1)[1])
            except ValueError:
                return -1
    return -1


def _translate_errno(errno: int) -> str:
    messages = {
        1: "operation not permitted",
        2: "no such device",
        17: "the interface already exists",
        22: "invalid argument",
        98: "address already in use",
        100: "network is down",
        105: "no buffer space available",
    }
    return messages.get(errno, "errno %d" % errno)


def apply_set(config: dict, path: str | None = None,
              timeout: float = DEFAULT_TIMEOUT) -> None:
    """Apply ``config`` to a running userspace interface."""
    target = path or socket_path(config.get("interface") or "proton0")
    payload = build_set_request(config)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(target)
            sock.sendall(payload)
            lines = _read_response(sock, timeout)
    except FileNotFoundError:
        raise UapiError("no WireGuard interface is listening on %s" % target)
    except (ConnectionRefusedError, socket.timeout, OSError) as exc:
        raise UapiError("cannot talk to %s: %s" % (target, exc))
    errno = _errno_of(lines)
    if errno != 0:
        raise UapiError("the interface rejected the configuration: %s"
                        % _translate_errno(errno))


def parse_get_response(lines: list) -> dict:
    """Parse a ``get=1`` dump into the same shape as ``wg show dump``."""
    result = {"peers": [], "listen_port": None, "fwmark": None,
              "latest_handshake": 0, "rx_bytes": 0, "tx_bytes": 0,
              "public_key": None}
    peer: dict = {}
    for line in lines:
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key == "errno":
            continue
        if key == "public_key":
            if peer:
                result["peers"].append(peer)
            peer = {"public_key": value, "allowed_ips": [],
                    "latest_handshake": 0, "rx_bytes": 0, "tx_bytes": 0,
                    "endpoint": None}
            continue
        if key == "private_key":
            result["public_key"] = None
            continue
        if key == "listen_port":
            try:
                result["listen_port"] = int(value)
            except ValueError:
                pass
            continue
        if key == "fwmark":
            result["fwmark"] = value if value not in ("0", "") else None
            continue
        if not peer:
            continue
        if key == "allowed_ip":
            peer["allowed_ips"].append(value)
        elif key == "endpoint":
            peer["endpoint"] = value
        elif key == "last_handshake_time_sec":
            try:
                peer["latest_handshake"] = int(value)
            except ValueError:
                peer["latest_handshake"] = 0
        elif key == "rx_bytes":
            try:
                peer["rx_bytes"] = int(value)
            except ValueError:
                pass
        elif key == "tx_bytes":
            try:
                peer["tx_bytes"] = int(value)
            except ValueError:
                pass
    if peer:
        result["peers"].append(peer)
    for entry in result["peers"]:
        entry["allowed_ips"] = ", ".join(entry["allowed_ips"])
        result["rx_bytes"] += entry["rx_bytes"]
        result["tx_bytes"] += entry["tx_bytes"]
        result["latest_handshake"] = max(result["latest_handshake"],
                                         entry["latest_handshake"])
    return result


def fetch_config(path: str | None = None, interface: str = "proton0",
                 timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Read the live state of a userspace interface."""
    target = path or socket_path(interface)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(target)
            sock.sendall(build_get_request())
            lines = _read_response(sock, timeout)
    except FileNotFoundError:
        raise UapiError("no WireGuard interface is listening on %s" % target)
    except (ConnectionRefusedError, socket.timeout, OSError) as exc:
        raise UapiError("cannot talk to %s: %s" % (target, exc))
    return parse_get_response(lines)
