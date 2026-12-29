"""Proton VPN for Ubuntu Touch - application package.

The package is deliberately dependency-free: Ubuntu Touch ships Python 3.12
with no third-party wheels available to click apps, so everything here is
standard library plus the vendored pure-Python crypto in this directory.
"""

__version__ = "1.0.1"

#: Version of the Proton client this build identifies as.  Proton's API gates
#: requests on ``x-pm-appversion`` and retires old values (``Code`` 5003), so
#: this is read from settings at runtime and can be overridden without a
#: rebuild (Settings -> Advanced -> client version).
#:
#: Measured against the live API on 2026-12-28: ``linux-vpn-gui`` must be at
#: least 5.2.0 for /auth/info to answer (5.1.0.0 and everything Proton has
#: actually published for Linux, up to 4.22.0, are refused), while higher
#: values are accepted.  The default therefore sits above the floor with some
#: headroom, and PROTON_APP_VERSION_FALLBACKS gives the transport something to
#: fall back on if Proton raises the floor again.
PROTON_APP_VERSION = "5.30.0.0"

#: Proton's API client family.  The Linux GUI client identifies itself as
#: ``linux-vpn-gui@<version>``; see the official proton-vpn-api-core
#: SessionHolder._get_app_version_header_value.
PROTON_APP_FAMILY = "linux-vpn-gui"

#: Alternative identities to try, in order, if Proton refuses the version above
#: with ``Code`` 5003.  Each entry is a complete header value (family@version),
#: so a different client family can be used as a last resort.  Whichever one
#: works is remembered for the next launch.
PROTON_APP_VERSION_FALLBACKS = (
    "linux-vpn-gui@5.2.0.0",
    "windows-vpn@4.22.0+deb12",
)

#: API hosts, tried in order.
PROTON_API_HOSTS = (
    "https://vpn-api.proton.me",
    "https://api.protonmail.ch",
    "https://api.protonvpn.ch",
)

#: WireGuard UDP ports Proton listens on, most-preferred first.  These are the
#: defaults from Proton's /vpn/v2/clientconfig (DefaultPorts.WireGuard.UDP).
WIREGUARD_PORTS = (443, 88, 1224, 51820, 500, 4500)

#: Addresses Proton hands to WireGuard clients (identical across all servers:
#: the peer is authenticated by its registered public key, not by its address).
WIREGUARD_CLIENT_IPV4 = "10.2.0.2"
WIREGUARD_CLIENT_IPV6 = "2a07:b944::2:2"
WIREGUARD_DNS_IPV4 = "10.2.0.1"
WIREGUARD_DNS_IPV6 = "2a07:b944::2:1"
WIREGUARD_MTU = 1420

APP_ID = "protonvpn.ut"
APP_NAME = "Proton VPN"
