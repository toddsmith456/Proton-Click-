"""The generated route/firewall plan - the most dangerous code in the app.

A mistake here does not fail loudly: it silently leaves a phone with no
networking, or with traffic escaping the tunnel while the UI says "connected".
So the plan is asserted command by command, for every combination of device
capabilities the app supports.
"""

import pytest

from protonvpn import netplan

KERNEL_CAPS = netplan.Capabilities(kernel_wireguard=True, wg_tool="/usr/bin/wg",
                                   ip_tool="/sbin/ip", iptables="/sbin/iptables",
                                   ip6tables="/sbin/ip6tables",
                                   kill_switch_supported=True)

USERSPACE_CAPS = netplan.Capabilities(kernel_wireguard=False,
                                      wireguard_go="/usr/local/lib/protonvpn-ut/wireguard-go",
                                      wg_tool="/usr/bin/wg", ip_tool="/sbin/ip",
                                      iptables="/sbin/iptables",
                                      ip6tables="/sbin/ip6tables",
                                      kill_switch_supported=True)

DEFAULT_ROUTES = [{"family": "inet", "via": "192.168.1.1", "dev": "wlan0"}]

CONFIG = {"setconf": "[Interface]\nPrivateKey = abc\n", "endpoint_host": "185.159.158.1"}


def plan(**kwargs):
    options = dict(config_json=CONFIG, capabilities=KERNEL_CAPS,
                   default_routes=DEFAULT_ROUTES, setconf=CONFIG["setconf"],
                   address=["10.2.0.2/32"], dns=["10.2.0.1"], mtu=1420)
    options.update(kwargs)
    return netplan.build_up_plan(**options)


def flat(steps):
    return [" ".join(str(part) for part in step) for step in steps]


def cmds(steps, tool="/sbin/ip"):
    """Render steps without the leading tool path, for readable assertions."""
    out = []
    for step in steps:
        parts = [str(p) for p in step]
        if parts and parts[0].startswith("/"):
            parts = parts[1:]
        out.append(" ".join(parts))
    return out


def test_kernel_interface_creation_and_fwmark():
    result = plan()
    joined = cmds(result.steps)
    assert "link add dev proton0 type wireguard" in joined
    assert "setconf proton0 /run/protonvpn-ut/proton0.conf" in joined
    assert "set proton0 fwmark %d" % netplan.DEFAULT_FWMARK in joined
    assert result.userspace is False


def test_userspace_fallback_starts_wireguard_go():
    result = plan(capabilities=USERSPACE_CAPS,
                  tunnel={"private_key": "a" * 43 + "=",
                          "peer_public_key": "b" * 43 + "=",
                          "endpoint": "185.159.158.1:443",
                          "allowed_ips": ["0.0.0.0/0"]})
    assert result.userspace is True
    assert result.steps[0] == ["/usr/local/lib/protonvpn-ut/wireguard-go", "proton0"]
    # configured over the UAPI socket, not with the `wg` binary
    uapi_steps = [s for s in result.steps if s[0] == "__wg_uapi_set__"]
    assert len(uapi_steps) == 1
    assert uapi_steps[0][1]["fwmark"] == netplan.DEFAULT_FWMARK
    assert uapi_steps[0][1]["endpoint"] == "185.159.158.1:443"
    # and it must be cleaned up on teardown
    assert any(step[:2] == ["pkill", "-f"] for step in result.rollback)


def test_userspace_needs_tunnel_parameters():
    with pytest.raises(ValueError, match="tunnel parameters"):
        plan(capabilities=USERSPACE_CAPS)


def test_no_wireguard_backend_is_an_error():
    caps = netplan.Capabilities(wg_tool="/usr/bin/wg", ip_tool="/sbin/ip")
    with pytest.raises(ValueError, match="neither the kernel"):
        plan(capabilities=caps)


def test_kernel_without_wg_tool_falls_over_to_userspace():
    # A kernel module without the `wg` binary cannot be configured, so the plan
    # must pick the userspace backend if one is available.
    caps = netplan.Capabilities(kernel_wireguard=True, ip_tool="/sbin/ip",
                               wireguard_go="/opt/wireguard-go")
    result = plan(capabilities=caps, tunnel={"private_key": "x", "peer_public_key": "y"})
    assert result.userspace is True
    assert not caps.kernel_usable


def test_nothing_usable_at_all_is_an_error():
    caps = netplan.Capabilities(kernel_wireguard=True, ip_tool="/sbin/ip")
    with pytest.raises(ValueError, match="neither the kernel"):
        plan(capabilities=caps)


def test_policy_routing_prevents_the_tunnel_routing_itself():
    joined = cmds(plan().steps)
    assert "-4 rule add not fwmark 51820 table 51820" in joined
    assert "-4 rule add table main suppress_prefixlength 0" in joined
    assert "-4 route add default dev proton0 table 51820" in joined


def test_endpoint_route_is_pinned_to_the_physical_interface():
    joined = cmds(plan().steps)
    assert "-4 route add 185.159.158.1 via 192.168.1.1 dev wlan0" in joined


def test_endpoint_route_without_gateway():
    routes = [{"family": "inet", "dev": "rmnet0"}]
    joined = cmds(plan(default_routes=routes).steps)
    assert "-4 route add 185.159.158.1 dev rmnet0" in joined


def test_ipv6_can_be_disabled():
    result = plan(ipv6=False, address=["10.2.0.2/32", "2a07:b944::2:2/128"])
    joined = cmds(result.steps)
    assert not any(line.startswith("-6 ") for line in joined)
    assert not any("2a07" in line for line in joined)
    assert "-4 route add default dev proton0 table 51820" in joined


def test_ipv6_enabled_adds_dual_stack_rules():
    joined = cmds(plan(ipv6=True).steps)
    assert "-6 rule add not fwmark 51820 table 51820" in joined
    assert "-6 route add default dev proton0 table 51820" in joined


def test_addresses_are_added_and_up():
    joined = cmds(plan().steps)
    assert "-4 address add 10.2.0.2/32 dev proton0" in joined
    assert "link set mtu 1420 up dev proton0" in joined


def test_dns_is_written_and_restored():
    result = plan()
    assert result.dns_written
    assert any(step[0] == "__write_resolv_conf__" for step in result.steps)
    assert any(step[0] == "__restore_resolv_conf__" for step in result.rollback)


def test_no_dns_means_no_resolv_conf_changes():
    result = plan(dns=[])
    assert not result.dns_written
    assert not any(step[0] == "__write_resolv_conf__" for step in result.steps)


def test_kill_switch_rules_are_added_for_both_families():
    result = plan(kill_switch=True, ipv6=True)
    joined = flat(result.steps)
    rejections = [line for line in joined if "-j REJECT" in line]
    assert len(rejections) == 2
    assert all("! -o proton0" in line for line in rejections)
    assert all("--dst-type LOCAL" in line for line in rejections)


def test_kill_switch_without_iptables_is_reported_not_faked():
    caps = netplan.Capabilities(kernel_wireguard=True, wg_tool="/usr/bin/wg",
                                ip_tool="/sbin/ip", iptables=None, ip6tables=None)
    result = plan(capabilities=caps, kill_switch=True)
    assert any("kill switch" in note for note in result.notes)
    assert not any("-j REJECT" in " ".join(step) for step in result.steps)


def test_write_file_step_precedes_setconf():
    steps = plan().steps
    write_index = next(i for i, step in enumerate(steps) if step[0] == "__write_file__")
    setconf_index = next(i for i, step in enumerate(steps)
                         if "setconf" in " ".join(step))
    assert write_index < setconf_index
    assert steps[write_index][3] == "0600"      # config holds the private key


def test_rollback_is_in_reverse_order():
    result = plan(kill_switch=True)
    # Kill-switch rules are added last, so they are rolled back first, and the
    # IPv6 rule (added after the IPv4 one) comes before it.
    assert result.rollback[0][0] == "/sbin/ip6tables"
    assert result.rollback[1][0] == "/sbin/iptables"
    # The interface is created first, so it is destroyed last.
    assert result.rollback[-1] == ["/sbin/ip", "link", "del", "dev", "proton0"]


def test_down_plan_removes_everything_it_added():
    steps = flat(netplan.build_down_plan(interface="proton0", iptables="/sbin/iptables",
                                         ip6tables="/sbin/ip6tables"))
    assert any("rule del not fwmark 51820 table 51820" in line for line in steps)
    assert any("route del default dev proton0 table 51820" in line for line in steps)
    assert any("link del dev proton0" in line for line in steps)
    assert any("-D OUTPUT" in line for line in steps)
    assert any("__restore_resolv_conf__" in line for line in steps)


def test_down_plan_tolerates_missing_state():
    # Every kernel-level teardown step is marked "|| true" so a half-broken
    # state (interface already gone, rule already removed) still completes.
    steps = netplan.build_down_plan(interface="proton0")
    kernel_steps = [step for step in steps
                    if step[0] in ("/sbin/ip", "/sbin/iptables", "/sbin/ip6tables")]
    assert kernel_steps
    assert all("||" in step for step in kernel_steps)


def test_userspace_process_is_killed_on_down():
    steps = flat(netplan.build_down_plan(userspace_binary="/usr/local/lib/protonvpn-ut/wireguard-go"))
    assert any("pkill -f /usr/local/lib/protonvpn-ut/wireguard-go proton0" == line
               for line in steps)


# -- wg dump parsing ------------------------------------------------------

DUMP = (
    "privkey\tpubkey\t443\toff\n"
    "serverpubkey\t(none)\t185.159.158.1:443\t0.0.0.0/0, ::/0\t1700000000\t1024\t2048\t25\n"
)


def test_parse_wg_dump():
    parsed = netplan.parse_wg_dump(DUMP)
    assert parsed["listen_port"] == 443
    assert parsed["latest_handshake"] == 1700000000
    assert parsed["rx_bytes"] == 1024
    assert parsed["tx_bytes"] == 2048
    assert parsed["peers"][0]["endpoint"] == "185.159.158.1:443"


def test_parse_wg_dump_handles_no_handshake_yet():
    dump = ("privkey\tpubkey\t443\toff\n"
            "serverpubkey\t(none)\t1.2.3.4:443\t0.0.0.0/0\t0\t0\t0\t25\n")
    parsed = netplan.parse_wg_dump(dump)
    assert parsed["latest_handshake"] == 0
    assert parsed["peers"][0]["rx_bytes"] == 0


def test_parse_wg_dump_handles_empty_and_garbage():
    assert netplan.parse_wg_dump("")["peers"] == []
    assert netplan.parse_wg_dump("garbage\nmore\tgarbage")["peers"] == []


def test_parse_wg_dump_sums_multiple_peers():
    dump = DUMP + ("otherkey\t(none)\t1.1.1.1:443\t0.0.0.0/0\t1700000002\t5\t5\t25\n")
    parsed = netplan.parse_wg_dump(dump)
    assert len(parsed["peers"]) == 2
    assert parsed["rx_bytes"] == 1029
    assert parsed["latest_handshake"] == 1700000002


# -- misc -----------------------------------------------------------------

def test_resolve_conflict_finds_free_name():
    assert netplan.resolve_conflict("proton0", []) == "proton0"
    assert netplan.resolve_conflict("proton0", ["proton0"]) == "proton01"
    assert netplan.resolve_conflict("proton0", ["proton0", "proton01"]) == "proton02"


def test_endpoint_ips_only_accepts_literals():
    assert netplan.endpoint_ips_for("1.2.3.4") == ["1.2.3.4"]
    assert netplan.endpoint_ips_for("2001:db8::1") == ["2001:db8::1"]
    assert netplan.endpoint_ips_for("example.com") == []


def test_shell_join_quotes_dangerous_arguments():
    assert netplan.shell_join(["ip", "a b"]) == "ip 'a b'"
