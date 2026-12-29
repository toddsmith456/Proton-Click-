Unofficial [Proton VPN](https://protonvpn.com) client for **Ubuntu Touch 24.04-1.x**, packaged as a `click` for **arm64** — the Pixel 3a (`sargo`) and every other arm64 device the current framework supports.

## Install

```sh
adb push protonvpn.ut_1.0.0_arm64.click /tmp/
adb shell 'pkcon install-local --allow-untrusted /tmp/protonvpn.ut_1.0.0_arm64.click'
```

With `clickable`:

```sh
clickable install --arch arm64 --ssh phablet@<phone-ip>
```

Then sign in, hit **Quick connect**, and approve the password prompt (Ubuntu Touch asks for the device PIN/passphrase — that is `sudo`).

## What it does

* **Proton sign-in** over SRP-6a with TOTP two-factor, token refresh and a stored session.
* **Server list** from Proton's VPN API: grouped by country, with load, city, status and plan-tier filtering. Quick connect picks by Proton's own score.
* **WireGuard**, both backends: the kernel module where the device has one, and a bundled `wireguard-go` driven over the UAPI socket where it does not — which is the normal case on Halium kernels.
* **Full tunnel** with DNS takeover, an optional kill switch, IPv4-only or dual-stack, and selectable port.
* **Import** WireGuard `.conf` files downloaded from the Proton account page — a path that needs no API access at all.
* **Lomiri UI**: home, server list, sign-in, import, settings.

## Verified before this release

`tools/live_probe.py` needs no account and passed on 2026-12-28:

* client identity accepted by Proton's version gate;
* `/auth/info` answers and **its PGP signature verifies** against the fingerprint Proton's own client pins — Ed25519 and the OpenPGP subset implemented in-tree, since a click cannot use GnuPG;
* the SRP handshake reaches Proton's credential check (wrong password → `8002`);
* `/vpn/v2` and `/vpn/v2/logicals` routed and gated as expected.

216 automated tests pass, including the live signed modulus as a fixture, RFC 8032 and RFC 7748 vectors, GnuPG's own cleartext signature, the routing/DNS/kill-switch command plan, the sudo wrapper, and the click artefact itself.

## Known limits

* WireGuard over UDP only (no WireGuard-TLS/TCP), so networks that block all UDP will not connect.
* No split tunnelling, NetShield, port forwarding or always-on VPN.
* Full tunnel by default: LAN hosts are unreachable while connected.
* Unsigned click: sideload with `--allow-untrusted`.

**Not yet exercised on hardware**: signing in with a real account, actual tunnel bring-up (`/dev/net/tun`, `iptables`, `sudo` tickets), and Lomiri rendering. `docs/TESTPLAN.md` lists the on-device checks in the order to run them.

Proton VPN is a trademark of Proton AG. This is an independent client speaking Proton's API, not affiliated with or endorsed by them. GPL-3.0-or-later.
