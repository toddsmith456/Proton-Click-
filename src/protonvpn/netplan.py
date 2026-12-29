"""Decide *what* privileged commands a tunnel needs, without running anything.

Everything that can go wrong in a VPN client goes wrong here: routes that loop
the encrypted packets back into the tunnel, DNS that survives the tunnel going
down, a kill switch that never gets removed.  So the decision logic is a pure
function (:func:`build_up_plan`, :func:`build_down_plan`) and the root helper in
``helper_root.py`` only executes the result.  That makes the whole routing
strategy testable on a laptop, with no root, no tun device and no VPN server -
see ``tests/test_netplan.py``.

The routing scheme is wg-quick's, which solves the "tunnel routes itself" problem
with a firewall mark instead of an exclude route:

* WireGuard stamps its own outgoing packets with ``fwmark``;
* a policy rule sends everything *not* stamped into the tunnel's routing table;
* ``suppress_prefixlength 0`` keeps the main table in play for the rest.

Kill switch rules additionally drop anything that tries to leave the physical
interface while the tunnel is supposed to be up.
"""

from __future__ import annotations

import ipaddress
import shlex
from dataclasses import dataclass, field

__all__ = [
    "Capabilities",
    "TunnelPlan",
    "build_up_plan",
    "build_down_plan",
    "parse_wg_dump",
    "resolve_conflict",
]

DEFAULT_INTERFACE = "proton0"
DEFAULT_FWMARK = 0xCA6C  # "CA6C" - arbitrary but stable across app versions
DEFAULT_ROUTE_TABLE = 51820
RESOLV_CONF = "/etc/resolv.conf"
RESOLV_BACKUP = "/run/protonvpn-ut/resolv.conf.backup"


@dataclass
class Capabilities:
    """What this device can actually do - probed by the root helper."""

    kernel_wireguard: bool = False
    wireguard_go: str | None = None       # path to a usable userspace binary
    wg_tool: str | None = None            # path to `wg`
    ip_tool: str = "/sbin/ip"
    iptables: str | None = None
    ip6tables: str | None = None
    tun_device: bool = True
    route_tool: str | None = None
    kill_switch_supported: bool = False

    @property
    def kernel_usable(self) -> bool:
        """Kernel WireGuard also needs `wg` to speak netlink."""
        return bool(self.kernel_wireguard and self.wg_tool)

    @property
    def can_connect(self) -> bool:
        return bool(self.ip_tool and (self.kernel_usable or self.wireguard_go))

    def describe(self) -> dict:
        return {
            "kernel_wireguard": self.kernel_wireguard,
            "userspace_wireguard": bool(self.wireguard_go),
            "wg": self.wg_tool,
            "ip": self.ip_tool,
            "iptables": self.iptables,
            "ip6tables": self.ip6tables,
            "tun": self.tun_device,
            "kill_switch": self.kill_switch_supported,
            "can_connect": self.can_connect,
        }


@dataclass
class TunnelPlan:
    """An ordered list of commands, plus the facts needed to undo them."""

    steps: list = field(default_factory=list)          # list[list[str]]
    rollback: list = field(default_factory=list)       # list[list[str]]
    interface: str = DEFAULT_INTERFACE
    fwmark: int = DEFAULT_FWMARK
    route_table: int = DEFAULT_ROUTE_TABLE
    userspace: bool = False
    kill_switch: bool = False
    dns_written: bool = False
    notes: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "steps": self.steps,
            "rollback": self.rollback,
            "interface": self.interface,
            "userspace": self.userspace,
            "kill_switch": self.kill_switch,
            "dns_written": self.dns_written,
            "notes": self.notes,
        }


def _ip(ip_tool: str, *args) -> list:
    return [ip_tool] + [str(a) for a in args]


def _resolve_default_routes(routes: list) -> list:
    """Extract (gateway, device) pairs for IPv4/IPv6 default routes."""
    found = []
    for route in routes:
        gateway = None
        device = None
        for key, value in route.items():
            if key in ("via", "nexthop"):
                gateway = value
            elif key in ("dev", "device"):
                device = value
        found.append({"gateway": gateway, "device": device,
                      "family": route.get("family", "inet")})
    return found


def endpoint_ips_for(host: str) -> list:
    """Return the literal IPs a tunnel endpoint may use (no DNS at this layer)."""
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        return []


def build_up_plan(config_json: dict, capabilities: Capabilities,
                  default_routes: list | None = None,
                  interface: str = DEFAULT_INTERFACE,
                  kill_switch: bool = False,
                  setconf: str = "",
                  address: list | None = None,
                  dns: list | None = None,
                  mtu: int = 1420,
                  ipv6: bool = True,
                  userspace_binary: str | None = None,
                  tunnel: dict | None = None) -> TunnelPlan:
    """Build the sequence of commands that brings the tunnel up.

    ``default_routes`` is the output of the helper's probe of the physical
    default route; it is only used to pin the endpoint route before the tunnel
    takes over the default route (belt and braces next to the fwmark rule).
    """
    plan = TunnelPlan(interface=interface, kill_switch=kill_switch)
    ip_tool = capabilities.ip_tool or "/sbin/ip"
    wg_tool = capabilities.wg_tool
    use_kernel = capabilities.kernel_usable
    if not use_kernel and not (capabilities.wireguard_go or userspace_binary):
        raise ValueError("neither the kernel WireGuard module (with the `wg` "
                         "tool) nor a userspace implementation is available")
    if use_kernel and not wg_tool:
        raise ValueError("no `wg` tool available on this device")

    address = list(address or [])
    dns = list(dns or [])
    endpoint_host = config_json.get("endpoint_host") or ""
    endpoint_ips = endpoint_ips_for(endpoint_host)

    # 1. Create the interface -------------------------------------------------
    if use_kernel:
        plan.steps.append(_ip(ip_tool, "link", "add", "dev", interface,
                              "type", "wireguard"))
        plan.rollback.insert(0, _ip(ip_tool, "link", "del", "dev", interface))
        plan.notes.append("using the kernel WireGuard implementation")
    else:
        binary = userspace_binary or capabilities.wireguard_go
        if not binary:
            raise ValueError("kernel WireGuard is missing and no userspace "
                             "implementation was found")
        plan.userspace = True
        plan.steps.append([binary, interface])
        plan.rollback.insert(0, ["pkill", "-f", "%s %s" % (binary, interface)])
        plan.rollback.insert(1, _ip(ip_tool, "link", "del", "dev", interface))
        plan.notes.append("using userspace WireGuard (%s)" % binary)

    # 2. Apply the WireGuard configuration ------------------------------------
    if use_kernel:
        setconf_path = "/run/protonvpn-ut/%s.conf" % interface
        plan.steps.append(["__write_file__", setconf_path, setconf, "0600"])
        plan.rollback.insert(0, ["__remove_file__", setconf_path])
        plan.steps.append([wg_tool, "setconf", interface, setconf_path])
        plan.steps.append([wg_tool, "set", interface, "fwmark", str(plan.fwmark)])
    else:
        # Userspace: configured over wireguard-go's UAPI socket, so no `wg`
        # binary is needed on the device at all.
        if not tunnel:
            raise ValueError("the userspace backend needs the tunnel parameters")
        uapi_config = dict(tunnel)
        uapi_config.setdefault("interface", interface)
        uapi_config["fwmark"] = plan.fwmark
        plan.steps.append(["__wg_uapi_set__", uapi_config])

    # 3. Addresses and link state --------------------------------------------
    for addr in address:
        if ":" in addr and not ipv6:
            continue
        family = "-6" if ":" in addr else "-4"
        plan.steps.append(_ip(ip_tool, family, "address", "add", addr,
                              "dev", interface))
        plan.rollback.insert(0, _ip(ip_tool, family, "address", "del", addr,
                                    "dev", interface, "||", "true"))
    if mtu:
        plan.steps.append(_ip(ip_tool, "link", "set", "mtu", str(mtu),
                              "up", "dev", interface))
    else:
        plan.steps.append(_ip(ip_tool, "link", "set", "up", "dev", interface))

    # 4. Keep the endpoint reachable over the physical interface --------------
    for route in _resolve_default_routes(default_routes or []):
        gateway, device = route["gateway"], route["device"]
        if not device:
            continue
        family = "-6" if route["family"] == "inet6" else "-4"
        for ip in endpoint_ips:
            if (":" in ip) != (family == "-6"):
                continue
            if gateway:
                plan.steps.append(_ip(ip_tool, family, "route", "add", ip,
                                      "via", gateway, "dev", device))
                plan.rollback.insert(0, _ip(ip_tool, family, "route", "del", ip,
                                            "||", "true"))
            else:
                plan.steps.append(_ip(ip_tool, family, "route", "add", ip,
                                      "dev", device))
                plan.rollback.insert(0, _ip(ip_tool, family, "route", "del", ip,
                                            "||", "true"))

    # 5. Route everything through the tunnel ---------------------------------
    families = ["-4"] + (["-6"] if ipv6 else [])
    for family in families:
        plan.steps.append(_ip(ip_tool, family, "rule", "add", "not", "fwmark",
                              str(plan.fwmark), "table", str(plan.route_table)))
        plan.rollback.insert(0, _ip(ip_tool, family, "rule", "del", "not",
                                    "fwmark", str(plan.fwmark), "table",
                                    str(plan.route_table), "||", "true"))
        plan.steps.append(_ip(ip_tool, family, "rule", "add", "table", "main",
                              "suppress_prefixlength", "0"))
        plan.rollback.insert(0, _ip(ip_tool, family, "rule", "del", "table",
                                    "main", "suppress_prefixlength", "0", "||",
                                    "true"))
        plan.steps.append(_ip(ip_tool, family, "route", "add", "default", "dev",
                              interface, "table", str(plan.route_table)))
        plan.rollback.insert(0, _ip(ip_tool, family, "route", "del", "default",
                                    "dev", interface, "table",
                                    str(plan.route_table), "||", "true"))

    # 6. DNS -----------------------------------------------------------------
    if dns:
        plan.steps.append(["__write_resolv_conf__", RESOLV_CONF,
                           RESOLV_BACKUP, "\n".join("nameserver %s" % d for d in dns) + "\n"])
        plan.rollback.insert(0, ["__restore_resolv_conf__", RESOLV_CONF, RESOLV_BACKUP])
        plan.dns_written = True

    # 7. Kill switch ---------------------------------------------------------
    if kill_switch:
        if not (capabilities.iptables or capabilities.ip6tables):
            plan.notes.append("kill switch requested but no iptables found; skipped")
        else:
            for tool, family_ok in ((capabilities.iptables, True),
                                    (capabilities.ip6tables, ipv6)):
                if not tool or not family_ok:
                    continue
                rule = [tool, "-I", "OUTPUT", "!", "-o", interface,
                        "-m", "mark", "!", "--mark", str(plan.fwmark),
                        "-m", "addrtype", "!", "--dst-type", "LOCAL",
                        "-j", "REJECT"]
                plan.steps.append(rule)
                plan.rollback.insert(0, [tool, "-D", "OUTPUT", "!", "-o",
                                         interface, "-m", "mark", "!", "--mark",
                                         str(plan.fwmark), "-m", "addrtype",
                                         "!", "--dst-type", "LOCAL", "-j",
                                         "REJECT", "||", "true"])
            plan.notes.append("kill switch: non-tunnel traffic rejected")

    return plan


def build_down_plan(interface: str = DEFAULT_INTERFACE,
                    fwmark: int = DEFAULT_FWMARK,
                    route_table: int = DEFAULT_ROUTE_TABLE,
                    ip_tool: str = "/sbin/ip",
                    iptables: str | None = None,
                    ip6tables: str | None = None,
                    userspace_binary: str | None = None,
                    dns_written: bool = True,
                    ipv6: bool = True) -> list:
    """Commands that undo a tunnel, tolerant of a half-broken state."""
    steps: list = []
    families = ["-4"] + (["-6"] if ipv6 else [])
    for family in families:
        steps.append(_ip(ip_tool, family, "rule", "del", "not", "fwmark",
                         str(fwmark), "table", str(route_table), "||", "true"))
        steps.append(_ip(ip_tool, family, "rule", "del", "table", "main",
                         "suppress_prefixlength", "0", "||", "true"))
        steps.append(_ip(ip_tool, family, "route", "del", "default", "dev",
                         interface, "table", str(route_table), "||", "true"))
    for tool in (iptables, ip6tables):
        if not tool:
            continue
        steps.append([tool, "-D", "OUTPUT", "!", "-o", interface, "-m", "mark",
                      "!", "--mark", str(fwmark), "-m", "addrtype", "!",
                      "--dst-type", "LOCAL", "-j", "REJECT", "||", "true"])
    if userspace_binary:
        steps.append(["pkill", "-f", "%s %s" % (userspace_binary, interface)])
    steps.append(_ip(ip_tool, "link", "del", "dev", interface, "||", "true"))
    if dns_written:
        steps.append(["__restore_resolv_conf__", RESOLV_CONF, RESOLV_BACKUP])
    steps.append(["__remove_file__", "/run/protonvpn-ut/%s.conf" % interface])
    return steps


def parse_wg_dump(dump: str) -> dict:
    """Parse ``wg show <iface> dump`` into peer statistics.

    Format (tab separated), one interface line then one line per peer:
    ``private_key  public_key  listen_port  fwmark``
    ``public_key  preshared_key  endpoint  allowed_ips  latest_handshake  rx  tx  keepalive``
    """
    lines = [line for line in (dump or "").splitlines() if line.strip()]
    result = {"peers": [], "listen_port": None, "fwmark": None,
              "latest_handshake": 0, "rx_bytes": 0, "tx_bytes": 0}
    if not lines:
        return result
    first = lines[0].split("\t")
    if len(first) >= 4:
        try:
            result["listen_port"] = int(first[2]) if first[2] not in ("", "off") else None
        except ValueError:
            pass
        result["fwmark"] = first[3] if first[3] not in ("off", "") else None
    for line in lines[1:]:
        parts = line.split("\t")
        if len(parts) < 8:
            continue
        try:
            handshake, rx, tx = int(parts[4]), int(parts[5]), int(parts[6])
        except ValueError:
            continue
        peer = {
            "public_key": parts[0],
            "endpoint": parts[2],
            "allowed_ips": parts[3],
            "latest_handshake": handshake,
            "rx_bytes": rx,
            "tx_bytes": tx,
        }
        result["peers"].append(peer)
        result["latest_handshake"] = max(result["latest_handshake"], handshake)
        result["rx_bytes"] += rx
        result["tx_bytes"] += tx
    return result


def resolve_conflict(name: str, existing: list) -> str:
    """Return ``name`` or a free variant of it (interfaces are capped at 15 chars)."""
    if name not in existing:
        return name
    for index in range(1, 100):
        candidate = "%s%d" % (name[:13], index)
        if candidate not in existing:
            return candidate
    raise ValueError("no free interface name")


def shell_join(step: list) -> str:
    """Render a step for logs, quoting safely."""
    return " ".join(shlex.quote(str(part)) for part in step)
