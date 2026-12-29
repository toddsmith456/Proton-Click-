"""Server list modelling, configuration building and .conf import."""

import base64
import json

import pytest

from protonvpn import wireguard as wg
from protonvpn.x25519 import keypair

PRIVATE_KEY, PUBLIC_KEY = keypair()


def physical(entry_ip="185.159.158.1", key="yKbYe2XwbeNN9CuPZcwMF/lJp6a62NEGiHCCfpfxrnE=",
             status=1, domain="node-ch-01.protonvpn.net"):
    return {"ID": "phys-%s" % (entry_ip or domain), "EntryIP": entry_ip, "ExitIP": "185.159.158.9",
            "Domain": domain, "Status": status, "Generation": 2,
            "X25519PublicKey": key, "ServicesDownReason": None}


def logical(name="CH#10", entry="CH", exit="CH", city="Zurich", tier=2,
            features=0, load=42, score=1.5, status=1, servers=None):
    return {"Name": name, "EntryCountry": entry, "ExitCountry": exit,
            "Domain": name.lower() + ".protonvpn.net", "Tier": tier,
            "Features": features, "City": city, "Score": score, "Load": load,
            "Status": status, "ID": name, "HostCountry": None,
            "Servers": servers if servers is not None else [physical()]}


# -- parsing --------------------------------------------------------------

def test_parse_logicals_builds_servers():
    servers = wg.parse_logicals({"LogicalServers": [logical(), logical(name="NL#1",
                                                                      entry="NL", exit="NL")]})
    assert len(servers) == 2
    first = servers[0]
    assert first.name == "CH#10"
    assert first.country == "Switzerland"
    assert first.flag == "🇨🇭"
    assert first.online
    assert first.best_physical().entry_ip == "185.159.158.1"


def test_parse_logicals_skips_garbage_entries():
    servers = wg.parse_logicals({"LogicalServers": [logical(), {"bad": "entry"}]})
    assert len(servers) == 1


def test_secure_core_and_badges():
    server = wg.parse_logicals([logical(features=wg.FEATURE_SECURE_CORE | wg.FEATURE_P2P,
                                        entry="CH", exit="SE")])[0]
    assert server.secure_core and server.p2p and not server.tor
    assert server.badges() == ["Secure Core", "P2P"]
    # The country shown is where traffic comes out, not where it enters.
    assert server.country_code == "SE"


def test_offline_server_is_detected():
    server = wg.parse_logicals([logical(servers=[physical(status=0)])])[0]
    assert not server.online
    assert server.best_physical() is None


def test_to_dict_is_json_serialisable():
    server = wg.parse_logicals([logical()])[0]
    json.dumps(server.to_dict(include_servers=True))


# -- selection ------------------------------------------------------------

def test_group_by_country_orders_accessed_countries_first():
    servers = wg.parse_logicals([
        logical(name="CH#1", entry="CH", exit="CH", tier=2, score=1.0),
        logical(name="ZZ#1", entry="ZZ", exit="ZZ", tier=3, score=0.1),
    ])
    groups = wg.group_by_country(servers, max_tier=2)
    assert [g["country_code"] for g in groups] == ["CH", "ZZ"]
    assert groups[0]["accessed"] is True
    assert groups[1]["accessed"] is False


def test_pick_best_server_respects_tier_and_load():
    servers = wg.parse_logicals([
        logical(name="PLUS#1", tier=2, score=1.0),
        logical(name="FREE#1", tier=0, score=5.0),
        logical(name="PLUS#2", tier=2, score=2.0),
        logical(name="OFFLINE#1", tier=0, score=0.1, status=0),
    ])
    best = wg.pick_best_server(servers, max_tier=0)
    assert best.name == "FREE#1"
    assert wg.pick_best_server(servers, max_tier=2).name == "PLUS#1"


def test_pick_best_server_returns_none_when_nothing_fits():
    servers = wg.parse_logicals([logical(tier=3)])
    assert wg.pick_best_server(servers, max_tier=0) is None


# -- configuration --------------------------------------------------------

def test_build_wireguard_config_ipv4_only():
    server = wg.parse_logicals([logical()])[0]
    config = wg.build_wireguard_config(PRIVATE_KEY, server, port=51820, ipv6=False)
    assert config.address == ["10.2.0.2/32"]
    assert config.endpoint == "185.159.158.1:51820"
    assert config.allowed_ips == ["0.0.0.0/0"]
    text = config.render_setconf()
    assert "[Interface]" in text and "PrivateKey = %s" % PRIVATE_KEY in text
    assert "PublicKey = yKbYe2XwbeNN9CuPZcwMF/lJp6a62NEGiHCCfpfxrnE=" in text
    assert "Endpoint = 185.159.158.1:51820" in text
    assert "PersistentKeepalive = 25" in text


def test_build_wireguard_config_dual_stack():
    server = wg.parse_logicals([logical()])[0]
    config = wg.build_wireguard_config(PRIVATE_KEY, server, ipv6=True)
    assert "2a07:b944::2:2/128" in config.address
    assert config.allowed_ips == ["0.0.0.0/0", "::/0"]


def test_default_port_prefers_proton_order():
    config = wg.build_wireguard_config(PRIVATE_KEY, wg.parse_logicals([logical()])[0])
    assert config.endpoint.endswith(":443")


def test_config_falls_back_to_domain_without_entry_ip():
    server = wg.parse_logicals([logical(servers=[physical(entry_ip=None)])])[0]
    config = wg.build_wireguard_config(PRIVATE_KEY, server, port=443)
    assert config.endpoint == "node-ch-01.protonvpn.net:443"


def test_build_config_rejects_unusable_server():
    offline = wg.parse_logicals([logical(servers=[physical(status=0)])])[0]
    with pytest.raises(ValueError):
        wg.build_wireguard_config(PRIVATE_KEY, offline)
    keyless = wg.parse_logicals([logical(servers=[physical(key=None)])])[0]
    with pytest.raises(ValueError):
        wg.build_wireguard_config(PRIVATE_KEY, keyless)


def test_public_key_is_derived_from_private():
    config = wg.build_wireguard_config(PRIVATE_KEY, wg.parse_logicals([logical()])[0])
    assert config.public_key() == PUBLIC_KEY


def test_render_conf_roundtrips_through_parser():
    config = wg.build_wireguard_config(PRIVATE_KEY, wg.parse_logicals([logical()])[0],
                                       ipv6=True)
    parsed = wg.parse_wireguard_conf(config.render_conf())
    assert parsed.private_key == config.private_key
    assert parsed.address == config.address
    assert parsed.endpoint == config.endpoint
    assert parsed.dns == config.dns


# -- validation -----------------------------------------------------------

@pytest.mark.parametrize("bad", ["not base64!", base64.b64encode(b"short").decode(),
                                 ""])
def test_validate_key_rejects_garbage(bad):
    with pytest.raises(ValueError):
        wg.validate_key(bad)


def test_validate_key_accepts_real_key():
    assert wg.validate_key(PUBLIC_KEY) == PUBLIC_KEY


# -- importing .conf files ------------------------------------------------

PROTON_CONF = """\
[Interface]
# NL-FREE#95
PrivateKey = {priv}
Address = 10.2.0.2/32
DNS = 10.2.0.1

[Peer]
# NL-FREE#95
PublicKey = yKbYe2XwbeNN9CuPZcwMF/lJp6a62NEGiHCCfpfxrnE=
AllowedIPs = 0.0.0.0/0
Endpoint = 87.101.90.34:51820
""".format(priv=PRIVATE_KEY)


def test_import_proton_download():
    config = wg.parse_wireguard_conf(PROTON_CONF)
    assert config.address == ["10.2.0.2/32"]
    assert config.dns == ["10.2.0.1"]
    assert config.endpoint == "87.101.90.34:51820"
    assert config.allowed_ips == ["0.0.0.0/0"]


def test_import_rejects_hooks_rather_than_ignoring_them():
    hostile = PROTON_CONF.replace("[Peer]", "PostUp = rm -rf /tmp/x\n[Peer]")
    with pytest.raises(ValueError, match="unsupported directive"):
        wg.parse_wireguard_conf(hostile)


def test_import_rejects_peer_hook():
    hostile = PROTON_CONF.replace("Endpoint = 87.101.90.34:51820",
                                  "Endpoint = 87.101.90.34:51820\nPreUp = id")
    with pytest.raises(ValueError, match="unsupported directive"):
        wg.parse_wireguard_conf(hostile)


@pytest.mark.parametrize("mutation,message", [
    ("PrivateKey = x", "missing required directive"),
    ("Address = 10.2.0.2-32", "does not appear to be"),
    ("DNS = 1.1.1.1:53", "not an IP"),
])
def test_import_rejects_bad_values(mutation, message):
    text = PROTON_CONF
    if mutation.startswith("PrivateKey"):
        text = text.replace("PrivateKey = %s" % PRIVATE_KEY, "")
    elif mutation.startswith("Address"):
        text = text.replace("Address = 10.2.0.2/32", mutation)
    else:
        text = text.replace("DNS = 10.2.0.1", mutation)
    with pytest.raises(ValueError, match=message):
        wg.parse_wireguard_conf(text)


def test_import_rejects_empty_file():
    with pytest.raises(ValueError):
        wg.parse_wireguard_conf("   \n\n")


def test_import_handles_comments_and_multiple_allowed_ips():
    text = PROTON_CONF.replace("AllowedIPs = 0.0.0.0/0",
                               "AllowedIPs = 0.0.0.0/0, ::/0  # everything")
    text = text.replace("Address = 10.2.0.2/32",
                        "Address = 10.2.0.2/32, 2a07:b944::2:2/128")
    config = wg.parse_wireguard_conf(text)
    assert config.allowed_ips == ["0.0.0.0/0", "::/0"]
    assert len(config.address) == 2
