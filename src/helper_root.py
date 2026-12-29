#!/usr/bin/env python3
"""Root-side helper for Proton VPN on Ubuntu Touch.

Ubuntu Touch gives a click app no way to create a tun device, change routes or
touch DNS: that needs root.  This script is the entire privileged surface of the
app.  It is invoked through ``sudo`` with a JSON request on stdin and prints a
single JSON object on stdout - it never evaluates shell strings, never takes a
password as an argument, and does nothing by itself.

Actions:

    probe              report what this device can do
    up                 bring a tunnel up from a plan built by netplan.py
    down               tear the tunnel down (tolerant of a broken state)
    status             interface + WireGuard peer statistics

Only these four strings are accepted; anything else exits non-zero.

Installation: the app copies this file to /usr/local/lib/protonvpn-ut/ (root
owned, mode 0755) on first use and refuses to run a copy that is writable by
anyone but root.  See docs/SECURITY.md.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from protonvpn import wguapi  # noqa: E402
from protonvpn.netplan import (  # noqa: E402
    DEFAULT_FWMARK,
    DEFAULT_INTERFACE,
    DEFAULT_ROUTE_TABLE,
    RESOLV_BACKUP,
    RESOLV_CONF,
    Capabilities,
    build_down_plan,
    build_up_plan,
    parse_wg_dump,
)

STATE_DIR = "/run/protonvpn-ut"
STATE_FILE = os.path.join(STATE_DIR, "state.json")
LOG_FILE = "/var/log/protonvpn-ut.log"
IFACE_RE = re.compile(r"^[a-zA-Z0-9_]{1,15}$")


# --------------------------------------------------------------------------
# plumbing
# --------------------------------------------------------------------------

def log(message: str) -> None:
    try:
        with open(LOG_FILE, "a") as handle:
            handle.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), message))
    except OSError:
        pass


def reply(payload: dict, code: int = 0) -> None:
    sys.stdout.write(json.dumps(payload))
    sys.stdout.write("\n")
    sys.stdout.flush()
    raise SystemExit(code)


def which(*names) -> str | None:
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    for candidate in ("/usr/sbin/" + names[0], "/sbin/" + names[0],
                      "/usr/bin/" + names[0]):
        if os.path.exists(candidate):
            return candidate
    return None


def run(step, timeout: int = 30):
    """Execute one step.  ``"||"`` marks the rest as ignorable-but-run."""
    step = [str(part) for part in step]
    tolerant = False
    if "||" in step:
        tolerant = True
        step = step[:step.index("||")]
    try:
        completed = subprocess.run(step, capture_output=True, text=True,
                                   timeout=timeout, check=False)
    except FileNotFoundError:
        return {"step": step, "rc": 127, "stdout": "", "stderr": "not found"}
    except subprocess.TimeoutExpired:
        return {"step": step, "rc": 124, "stdout": "", "stderr": "timeout"}
    result = {"step": step, "rc": completed.returncode,
              "stdout": completed.stdout.strip()[:4000],
              "stderr": completed.stderr.strip()[:4000]}
    result["tolerant"] = tolerant
    return result


def ensure_state_dir() -> None:
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(STATE_DIR, 0o700)
    except OSError:
        pass


def save_state(data: dict) -> None:
    ensure_state_dir()
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as handle:
        json.dump(data, handle)
    os.chmod(tmp, 0o600)
    os.replace(tmp, STATE_FILE)


def load_state() -> dict:
    try:
        with open(STATE_FILE) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


# --------------------------------------------------------------------------
# probes
# --------------------------------------------------------------------------

def probe_capabilities() -> Capabilities:
    caps = Capabilities()
    caps.ip_tool = which("ip") or "/sbin/ip"
    caps.wg_tool = which("wg")
    caps.iptables = which("iptables")
    caps.ip6tables = which("ip6tables", "iptables")
    caps.tun_device = os.path.exists("/dev/net/tun")

    # wireguard-go is shipped inside the click; the app passes its path on PATH.
    for candidate in (
        os.environ.get("PROTONVPN_WIREGUARD_GO"),
        which("wireguard-go"),
        "/usr/local/lib/protonvpn-ut/wireguard-go",
        "/usr/bin/wireguard-go",
    ):
        if candidate and os.path.exists(candidate):
            caps.wireguard_go = candidate
            break

    # Can the kernel do WireGuard?  Try a throwaway interface.
    if caps.ip_tool and os.path.exists(caps.ip_tool):
        result = run([caps.ip_tool, "link", "add", "dev", "pvt-probe0", "type",
                      "wireguard"], timeout=10)
        if result["rc"] == 0:
            caps.kernel_wireguard = True
            run([caps.ip_tool, "link", "del", "dev", "pvt-probe0"])
    if caps.kernel_wireguard and not caps.wg_tool:
        # The kernel module alone is not enough: `wg` speaks the netlink API.
        caps.kernel_wireguard = False
    caps.kill_switch_supported = bool(caps.iptables)
    return caps


def default_routes(ip_tool: str) -> list:
    routes = []
    for family, flag in (("inet", "-4"), ("inet6", "-6")):
        result = run([ip_tool, flag, "route", "show", "default"])
        if result["rc"] != 0:
            continue
        for line in result["stdout"].splitlines():
            tokens = line.split()
            if not tokens:
                continue
            entry = {"family": family}
            if "via" in tokens:
                entry["via"] = tokens[tokens.index("via") + 1]
            if "dev" in tokens:
                entry["dev"] = tokens[tokens.index("dev") + 1]
            if "dev" in entry:
                routes.append(entry)
    return routes


def interface_exists(ip_tool: str, name: str) -> bool:
    result = run([ip_tool, "link", "show", "dev", name], timeout=10)
    return result["rc"] == 0


# --------------------------------------------------------------------------
# special steps
# --------------------------------------------------------------------------

def write_conf_file(path: str, content: str, mode: str) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with open(path, "w") as handle:
        handle.write(content)
    os.chmod(path, int(mode, 8))


def write_resolv_conf(target: str, backup: str, content: str) -> None:
    """Point the resolver at the tunnel, remembering what was there before."""
    ensure_state_dir()
    state = load_state()
    if not os.path.exists(backup):
        try:
            if os.path.islink(target):
                state["resolv_conf_link"] = os.readlink(target)
            elif os.path.exists(target):
                shutil.copy2(target, backup)
        except OSError as exc:
            log("cannot back up %s: %s" % (target, exc))
    # Replace the file itself: on Ubuntu Touch resolv.conf is often a symlink
    # into NetworkManager's runtime directory, which NM rewrites at will.
    if os.path.islink(target) or os.path.exists(target):
        try:
            os.unlink(target)
        except OSError:
            pass
    with open(target, "w") as handle:
        handle.write(content)
    state["dns_written"] = True
    save_state(state)


def restore_resolv_conf(target: str, backup: str) -> None:
    state = load_state()
    link = state.pop("resolv_conf_link", None)
    if link:
        try:
            if os.path.exists(target):
                os.unlink(target)
            os.symlink(link, target)
        except OSError as exc:
            log("cannot restore %s symlink: %s" % (target, exc))
            link = None
    if not link and os.path.exists(backup):
        try:
            if os.path.exists(target):
                os.unlink(target)
            shutil.copy2(backup, target)
            os.unlink(backup)
        except OSError as exc:
            log("cannot restore %s: %s" % (target, exc))
    state["dns_written"] = False
    save_state(state)


def remove_file(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def execute(step, results: list) -> bool:
    """Run one plan step.  Returns False if a non-tolerant step failed."""
    if not isinstance(step, list) or not step:
        return True
    head = step[0]
    try:
        if head == "__write_file__":
            write_conf_file(step[1], step[2], step[3] if len(step) > 3 else "0600")
            results.append({"step": ["write_file", step[1]], "rc": 0})
            return True
        if head == "__write_resolv_conf__":
            write_resolv_conf(step[1], step[2], step[3])
            results.append({"step": ["write_resolv_conf"], "rc": 0})
            return True
        if head == "__restore_resolv_conf__":
            restore_resolv_conf(step[1], step[2])
            results.append({"step": ["restore_resolv_conf"], "rc": 0})
            return True
        if head == "__remove_file__":
            remove_file(step[1])
            results.append({"step": ["remove_file", step[1]], "rc": 0})
            return True
        if head == "__wg_uapi_set__":
            # wireguard-go needs a moment to create its socket after start-up.
            last_error = None
            for _ in range(20):
                try:
                    wguapi.apply_set(step[1])
                    results.append({"step": ["wg_uapi_set"], "rc": 0})
                    return True
                except wguapi.UapiError as exc:
                    last_error = exc
                    time.sleep(0.25)
            results.append({"step": ["wg_uapi_set"], "rc": 1,
                            "stderr": str(last_error)})
            return False
    except OSError as exc:
        results.append({"step": step, "rc": 1, "stderr": str(exc)})
        return False

    result = run(step)
    results.append(result)
    if result["rc"] != 0 and not result.get("tolerant"):
        return False
    return True


# --------------------------------------------------------------------------
# actions
# --------------------------------------------------------------------------

def action_probe(_request: dict) -> dict:
    caps = probe_capabilities()
    return {
        "ok": True,
        "capabilities": caps.describe(),
        "default_routes": default_routes(caps.ip_tool),
        "wireguard_go": caps.wireguard_go,
        "wg": caps.wg_tool,
        "iptables": caps.iptables,
        "ip": caps.ip_tool,
    }


def action_up(request: dict) -> dict:
    interface = request.get("interface") or DEFAULT_INTERFACE
    if not IFACE_RE.match(interface):
        return {"ok": False, "error": "invalid interface name"}

    caps = probe_capabilities()
    if not caps.can_connect:
        return {"ok": False, "error": "this device has no usable WireGuard "
                                      "implementation",
                "capabilities": caps.describe()}

    config = request.get("config") or {}
    if not config.get("setconf"):
        return {"ok": False, "error": "missing WireGuard configuration"}

    # Never leave a previous tunnel behind: half-applied state is how people
    # end up with a phone that has no working networking at all.
    if interface_exists(caps.ip_tool, interface):
        action_down({"interface": interface, "ipv6": request.get("ipv6", True)})

    try:
        plan = build_up_plan(
            config_json=config,
            capabilities=caps,
            default_routes=default_routes(caps.ip_tool),
            interface=interface,
            kill_switch=bool(request.get("kill_switch")),
            setconf=config.get("setconf", ""),
            address=config.get("address") or [],
            dns=config.get("dns") or [],
            mtu=int(config.get("mtu") or 1420),
            ipv6=bool(request.get("ipv6", True)),
            tunnel=config.get("tunnel") or None,
        )
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "capabilities": caps.describe()}

    results: list = []
    for step in plan.steps:
        if not execute(step, results):
            log("step failed: %s" % (step,))
            # Undo in reverse so the device is never left half-configured.
            rollback_results: list = []
            for undo in plan.rollback:
                execute(undo, rollback_results)
            load_state()  # refresh
            save_state({})
            return {
                "ok": False,
                "error": "failed while bringing the tunnel up: %s" % (
                    results[-1].get("stderr") or results[-1].get("step")),
                "log": results,
                "rolled_back": True,
                "capabilities": caps.describe(),
            }

    save_state({
        "interface": plan.interface,
        "fwmark": plan.fwmark,
        "route_table": plan.route_table,
        "userspace": plan.userspace,
        "kill_switch": plan.kill_switch,
        "dns_written": plan.dns_written,
        "ipv6": bool(request.get("ipv6", True)),
        "started_at": int(time.time()),
        "ipp_tool": caps.ip_tool,
        "iptables": caps.iptables,
        "ip6tables": caps.ip6tables,
        "wireguard_go": caps.wireguard_go,
    })

    stats = collect_status(caps, interface)
    return {
        "ok": True,
        "interface": plan.interface,
        "userspace": plan.userspace,
        "kill_switch": plan.kill_switch,
        "notes": plan.notes,
        "status": stats,
        "log": results,
        "capabilities": caps.describe(),
    }


def action_down(request: dict) -> dict:
    state = load_state()
    interface = request.get("interface") or state.get("interface") or DEFAULT_INTERFACE
    if not IFACE_RE.match(interface):
        return {"ok": False, "error": "invalid interface name"}
    ip_tool = state.get("ipp_tool") or which("ip") or "/sbin/ip"

    steps = build_down_plan(
        interface=interface,
        fwmark=int(state.get("fwmark") or DEFAULT_FWMARK),
        route_table=int(state.get("route_table") or DEFAULT_ROUTE_TABLE),
        ip_tool=ip_tool,
        iptables=state.get("iptables") or which("iptables"),
        ip6tables=state.get("ip6tables") or which("ip6tables"),
        userspace_binary=state.get("wireguard_go") if state.get("userspace") else None,
        dns_written=bool(state.get("dns_written", True)),
        ipv6=bool(state.get("ipv6", True)),
    )
    results: list = []
    for step in steps:
        execute(step, results)
    save_state({})
    return {"ok": True, "interface": interface, "log": results,
            "status": {"connected": False}}


def collect_status(caps: Capabilities, interface: str,
                   userspace: bool | None = None) -> dict:
    status = {"connected": False, "interface": interface}
    if not interface_exists(caps.ip_tool, interface):
        return status
    status["connected"] = True
    state = load_state()
    if userspace is None:
        userspace = bool(state.get("userspace"))
    if userspace:
        try:
            status.update(wguapi.fetch_config(interface=interface))
        except wguapi.UapiError as exc:
            status["error"] = str(exc)
    elif caps.wg_tool:
        result = run([caps.wg_tool, "show", interface, "dump"], timeout=10)
        if result["rc"] == 0:
            status.update(parse_wg_dump(result["stdout"]))
    addresses = run([caps.ip_tool, "-o", "address", "show", "dev", interface],
                    timeout=10)
    status["addresses"] = addresses["stdout"]
    return status


def action_status(request: dict) -> dict:
    state = load_state()
    interface = request.get("interface") or state.get("interface") or DEFAULT_INTERFACE
    caps = probe_capabilities()
    status = collect_status(caps, interface)
    status["started_at"] = state.get("started_at")
    status["userspace"] = bool(state.get("userspace"))
    status["kill_switch"] = bool(state.get("kill_switch"))
    status["token_matches"] = state.get("token") == request.get("token") or None
    return {"ok": True, "status": status, "capabilities": caps.describe()}


ACTIONS = {
    "probe": action_probe,
    "up": action_up,
    "down": action_down,
    "status": action_status,
}


def main() -> None:
    if os.geteuid() != 0:
        reply({"ok": False, "error": "this helper must run as root"}, code=2)
    if len(sys.argv) < 2 or sys.argv[1] not in ACTIONS:
        reply({"ok": False, "error": "usage: helper_root.py "
                                     "{probe|up|down|status}"}, code=2)
    action = sys.argv[1]
    raw = sys.stdin.read()
    try:
        request = json.loads(raw) if raw.strip() else {}
    except ValueError:
        reply({"ok": False, "error": "request is not valid JSON"}, code=2)
    try:
        result = ACTIONS[action](request)
    except Exception as exc:  # noqa: BLE001 - never leak a traceback to the app
        log("unhandled error in %s: %r" % (action, exc))
        reply({"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}, code=1)
    reply(result, code=0 if result.get("ok") else 1)


if __name__ == "__main__":
    main()
