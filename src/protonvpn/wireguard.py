"""Server model, server-list presentation and WireGuard configuration handling.

Three jobs live here:

* turn Proton's ``LogicalServers`` payload into something the UI can render
  (countries, cities, loads, feature badges),
* build a ``wg setconf`` configuration for a chosen server, and
* read back the ``.conf`` files users download from account.protonvpn.com, so
  the app is useful even when the API path is unavailable.

Nothing here touches the network or the filesystem - ``tests/test_wireguard.py``
covers the parsing and rendering in isolation.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re

from . import (
    WIREGUARD_CLIENT_IPV4,
    WIREGUARD_CLIENT_IPV6,
    WIREGUARD_DNS_IPV4,
    WIREGUARD_MTU,
    WIREGUARD_PORTS,
)
from .country_names import country_name, flag_emoji
from .x25519 import x25519_base

__all__ = [
    "PhysicalServer",
    "Server",
    "WireGuardConfig",
    "parse_logicals",
    "group_by_country",
    "pick_best_server",
    "build_wireguard_config",
    "parse_wireguard_conf",
    "validate_key",
]

# Proton's feature bitfield on logical servers.
FEATURE_SECURE_CORE = 1 << 0
FEATURE_TOR = 1 << 1
FEATURE_P2P = 1 << 2
FEATURE_STREAMING = 1 << 3
FEATURE_IPV6 = 1 << 4


def validate_key(key_b64: str) -> str:
    """Validate an X25519 key in WireGuard's base64 form."""
    try:
        raw = base64.b64decode(key_b64, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("key is not valid base64")
    if len(raw) != 32:
        raise ValueError("key must decode to 32 bytes")
    return key_b64


class PhysicalServer:
    """One physical machine behind a logical server."""

    __slots__ = ("id", "entry_ip", "exit_ip", "domain", "enabled",
                 "x25519_public_key", "label")

    def __init__(self, data: dict) -> None:
        self.id = data.get("ID")
        self.entry_ip = data.get("EntryIP")
        self.exit_ip = data.get("ExitIP")
        self.domain = data.get("Domain")
        self.enabled = data.get("Status") == 1
        self.x25519_public_key = data.get("X25519PublicKey")
        self.label = data.get("Label") or ""

    @property
    def usable(self) -> bool:
        # EntryIP is always present in practice; Domain is the fallback for
        # servers that are only reachable by name.
        return bool(self.enabled and (self.entry_ip or self.domain)
                    and self.x25519_public_key)


class Server:
    """One logical server (what the UI lists as "CH#10")."""

    __slots__ = ("id", "name", "entry_country", "exit_country", "city", "tier",
                 "features", "load", "score", "status", "physical_servers",
                 "gateway", "host_country")

    def __init__(self, data: dict) -> None:
        self.id = data.get("ID")
        self.name = data.get("Name") or ""
        self.entry_country = data.get("EntryCountry") or ""
        self.exit_country = data.get("ExitCountry") or ""
        self.city = data.get("City") or ""
        self.tier = int(data.get("Tier") or 0)
        self.features = int(data.get("Features") or 0)
        self.load = int(data.get("Load") or 0)
        try:
            self.score = float(data.get("Score") or 0)
        except (TypeError, ValueError):
            self.score = 0.0
        self.status = int(data.get("Status") or 0)
        self.host_country = data.get("HostCountry") or ""
        self.gateway = data.get("Gateway") or ""
        self.physical_servers = [PhysicalServer(p) for p in
                                 (data.get("Servers") or [])]

    # -- presentation ------------------------------------------------------

    @property
    def country_code(self) -> str:
        """Country the user experiences (exit country), which is what they pick."""
        return (self.exit_country or self.entry_country).upper()

    @property
    def country(self) -> str:
        return country_name(self.country_code)

    @property
    def flag(self) -> str:
        return flag_emoji(self.country_code)

    @property
    def secure_core(self) -> bool:
        return bool(self.features & FEATURE_SECURE_CORE)

    @property
    def p2p(self) -> bool:
        return bool(self.features & FEATURE_P2P)

    @property
    def tor(self) -> bool:
        return bool(self.features & FEATURE_TOR)

    @property
    def streaming(self) -> bool:
        return bool(self.features & FEATURE_STREAMING)

    @property
    def online(self) -> bool:
        return self.status == 1 and any(p.usable for p in self.physical_servers)

    def badges(self) -> list:
        out = []
        if self.secure_core:
            out.append("Secure Core")
        if self.tor:
            out.append("Tor")
        if self.p2p:
            out.append("P2P")
        if self.streaming:
            out.append("Streaming")
        return out

    def best_physical(self) -> PhysicalServer | None:
        usable = [p for p in self.physical_servers if p.usable]
        if not usable:
            return None
        # Prefer the first usable entry; Proton orders them by proximity.
        return usable[0]

    def to_dict(self, include_servers: bool = False) -> dict:
        data = {
            "id": self.id,
            "name": self.name,
            "country": self.country,
            "country_code": self.country_code,
            "flag": self.flag,
            "city": self.city,
            "tier": self.tier,
            "load": self.load,
            "online": self.online,
            "badges": self.badges(),
            "secure_core": self.secure_core,
            "p2p": self.p2p,
            "tor": self.tor,
        }
        if include_servers:
            data["servers"] = [
                {"id": p.id, "entry_ip": p.entry_ip, "domain": p.domain,
                 "online": p.usable}
                for p in self.physical_servers
            ]
        return data

    def __repr__(self) -> str:
        return "Server<%s %s load=%s>" % (self.name, self.country_code, self.load)


def parse_logicals(payload: list | dict) -> list:
    """Build :class:`Server` objects from a ``LogicalServers`` payload."""
    if isinstance(payload, dict):
        payload = payload.get("LogicalServers") or []
    servers = []
    for entry in payload or []:
        if not isinstance(entry, dict) or not entry.get("Name"):
            # Proton has been known to add non-server objects to the payload;
            # anything without a name is not something we can show or dial.
            continue
        try:
            servers.append(Server(entry))
        except (TypeError, ValueError):
            continue
    return servers


def pick_best_server(servers, max_tier: int = 2, require_online: bool = True,
                     allowed_tiers=None):
    """Pick the fastest server the account is entitled to (Proton's 'Quick connect')."""
    candidates = []
    for server in servers:
        if require_online and not server.online:
            continue
        if allowed_tiers is not None:
            if server.tier not in allowed_tiers:
                continue
        elif server.tier > max_tier:
            continue
        candidates.append(server)
    if not candidates:
        return None
    return min(candidates, key=lambda s: (s.score or 9999, s.load))


def group_by_country(servers, max_tier: int = 2, include_locked: bool = True) -> list:
    """Group servers per country for the country picker.

    Countries are ordered by the best server they contain, so the first entry is
    usually the one a quick-connect would have chosen.
    """
    groups: dict[str, dict] = {}
    for server in servers:
        if not include_locked and server.tier > max_tier:
            continue
        code = server.country_code
        group = groups.get(code)
        if group is None:
            group = groups[code] = {
                "country_code": code,
                "country": server.country,
                "flag": server.flag,
                "secure_core": server.secure_core,
                "servers": [],
                "best_score": float("inf"),
                "online_count": 0,
                "total_count": 0,
                "accessed": False,
                "min_tier": server.tier,
            }
        group["servers"].append(server)
        group["total_count"] += 1
        if server.online:
            group["online_count"] += 1
        if server.tier <= max_tier:
            group["accessed"] = True
        group["min_tier"] = min(group["min_tier"], server.tier)
        if server.online and server.tier <= max_tier:
            group["best_score"] = min(group["best_score"], server.score or 9999)

    result = []
    for group in groups.values():
        group["servers"].sort(key=lambda s: (not s.online, s.score or 9999, s.load))
        group["load"] = (min(s.load for s in group["servers"]
                             if s.online) if group["online_count"] else 100)
        result.append(group)
    result.sort(key=lambda g: (not g["accessed"], g["best_score"],
                               g["country"].lower()))
    return result


class WireGuardConfig:
    """A WireGuard configuration, renderable for ``wg`` and for ``.conf`` files."""

    def __init__(self, private_key: str, address: list, dns: list,
                 peer_public_key: str, endpoint: str, allowed_ips: list,
                 listen_port: int = 0, mtu: int = WIREGUARD_MTU,
                 persistent_keepalive: int = 25, comment: str = "",
                 preshared_key: str | None = None) -> None:
        self.private_key = validate_key(private_key)
        self.address = list(address)
        self.dns = list(dns)
        self.peer_public_key = validate_key(peer_public_key)
        self.endpoint = endpoint
        self.allowed_ips = list(allowed_ips)
        self.listen_port = listen_port
        self.mtu = mtu
        self.persistent_keepalive = persistent_keepalive
        self.comment = comment
        self.preshared_key = preshared_key

    # ``wg setconf`` understands only the parts that describe the tunnel;
    # addresses, DNS and MTU are applied by the root helper with ip(8).
    def render_setconf(self) -> str:
        lines = ["[Interface]", "PrivateKey = %s" % self.private_key]
        if self.listen_port:
            lines.append("ListenPort = %d" % self.listen_port)
        lines.append("")
        lines.append("[Peer]")
        lines.append("PublicKey = %s" % self.peer_public_key)
        if self.preshared_key:
            lines.append("PresharedKey = %s" % self.preshared_key)
        lines.append("AllowedIPs = %s" % ", ".join(self.allowed_ips))
        lines.append("Endpoint = %s" % self.endpoint)
        if self.persistent_keepalive:
            lines.append("PersistentKeepalive = %d" % self.persistent_keepalive)
        return "\n".join(lines) + "\n"

    def render_conf(self) -> str:
        """A complete wg-quick compatible file (for export/backup)."""
        lines = []
        if self.comment:
            for line in self.comment.splitlines():
                lines.append("# " + line)
        lines += ["[Interface]", "PrivateKey = %s" % self.private_key,
                  "Address = %s" % ", ".join(self.address)]
        if self.dns:
            lines.append("DNS = %s" % ", ".join(self.dns))
        if self.mtu:
            lines.append("MTU = %d" % self.mtu)
        lines += ["", "[Peer]", "PublicKey = %s" % self.peer_public_key,
                  "AllowedIPs = %s" % ", ".join(self.allowed_ips),
                  "Endpoint = %s" % self.endpoint]
        if self.persistent_keepalive:
            lines.append("PersistentKeepalive = %d" % self.persistent_keepalive)
        return "\n".join(lines) + "\n"

    def as_tunnel_dict(self) -> dict:
        """Parameters for the userspace (UAPI) backend."""
        return {
            "private_key": self.private_key,
            "peer_public_key": self.peer_public_key,
            "preshared_key": self.preshared_key,
            "endpoint": self.endpoint,
            "allowed_ips": list(self.allowed_ips),
            "listen_port": self.listen_port,
            "persistent_keepalive": self.persistent_keepalive,
        }

    def public_key(self) -> str:
        raw = base64.b64decode(self.private_key)
        return base64.b64encode(x25519_base(raw)).decode()


def _pick_port(preferred: int | None = None,
               available: tuple = WIREGUARD_PORTS) -> int:
    if preferred:
        return int(preferred)
    return int(available[0]) if available else 51820


def build_wireguard_config(private_key: str, server: Server,
                           port: int | None = None,
                           dns: str = WIREGUARD_DNS_IPV4,
                           mtu: int = WIREGUARD_MTU,
                           ipv6: bool = True) -> WireGuardConfig:
    """Build the tunnel configuration for ``server``."""
    physical = server.best_physical()
    if physical is None:
        raise ValueError("server %s has no usable physical endpoint" % server.name)
    if not physical.x25519_public_key:
        raise ValueError("server %s did not publish a WireGuard public key"
                         % server.name)

    address = ["%s/32" % WIREGUARD_CLIENT_IPV4]
    dns_list = [dns]
    allowed = ["0.0.0.0/0"]
    if ipv6:
        address.append("%s/128" % WIREGUARD_CLIENT_IPV6)
        allowed.append("::/0")

    endpoint_host = physical.entry_ip or physical.domain
    endpoint = "%s:%d" % (endpoint_host, _pick_port(port))
    return WireGuardConfig(
        private_key=private_key,
        address=address,
        dns=dns_list,
        peer_public_key=physical.x25519_public_key,
        endpoint=endpoint,
        allowed_ips=allowed,
        mtu=mtu,
        comment="%s (%s)\nProton VPN via %s" % (server.name, server.country,
                                                physical.domain or endpoint_host),
    )


# --------------------------------------------------------------------------
# Importing .conf files
# --------------------------------------------------------------------------

_INTERFACE_KEYS = {"privatekey": "private_key", "address": "address",
                   "dns": "dns", "mtu": "mtu", "listenport": "listen_port"}
_PEER_KEYS = {"publickey": "public_key", "allowedips": "allowed_ips",
              "endpoint": "endpoint", "persistentkeepalive": "keepalive",
              "presharedkey": "preshared_key"}


def parse_wireguard_conf(text: str) -> WireGuardConfig:
    """Parse a wg-quick style configuration file.

    Unknown directives (``PostUp`` and friends) are rejected rather than
    ignored: silently dropping firewall commands a user wrote into their config
    would be worse than refusing the import.
    """
    if not text or not text.strip():
        raise ValueError("the file is empty")

    interface: dict[str, str] = {}
    peer: dict[str, str] = {}
    section = None
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        lowered = line.lower()
        if lowered.startswith("[") and lowered.endswith("]"):
            section = lowered[1:-1]
            continue
        if "=" not in line:
            raise ValueError("line is not a key = value pair: %r" % raw_line)
        key, value = line.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if section == "interface":
            if key not in _INTERFACE_KEYS:
                raise ValueError(
                    "unsupported directive [Interface] %s (import only supports "
                    "PrivateKey, Address, DNS, MTU and ListenPort)" % key)
            interface[_INTERFACE_KEYS[key]] = value
        elif section == "peer":
            if key not in _PEER_KEYS:
                raise ValueError(
                    "unsupported directive [Peer] %s (import only supports "
                    "PublicKey, AllowedIPs, Endpoint, PersistentKeepalive and "
                    "PresharedKey)" % key)
            peer[_PEER_KEYS[key]] = value
        else:
            raise ValueError("directive %r is outside a [Interface]/[Peer] section"
                             % key)

    for required in ("private_key", "address", "public_key", "endpoint"):
        source = interface if required in ("private_key", "address") else peer
        if required not in source:
            raise ValueError("missing required directive: %s" % required)

    address = [a.strip() for a in interface["address"].split(",") if a.strip()]
    for value in address:
        ipaddress.ip_interface(value)  # raises ValueError on garbage

    dns = []
    for candidate in interface.get("dns", "").split(","):
        candidate = candidate.strip()
        if not candidate:
            continue
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            raise ValueError("DNS server %r is not an IP address" % candidate)
        dns.append(candidate)

    allowed = [a.strip() for a in peer.get("allowed_ips", "0.0.0.0/0").split(",")
               if a.strip()]
    for value in allowed:
        ipaddress.ip_network(value, strict=False)

    return WireGuardConfig(
        private_key=interface["private_key"],
        address=address,
        dns=dns,
        peer_public_key=peer["public_key"],
        endpoint=peer["endpoint"],
        allowed_ips=allowed,
        listen_port=int(interface.get("listen_port") or 0),
        mtu=int(interface.get("mtu") or WIREGUARD_MTU),
        persistent_keepalive=int(peer.get("keepalive") or 0),
        preshared_key=peer.get("preshared_key"),
        comment="imported configuration",
    )
