Unofficial [Proton VPN](https://protonvpn.com) client for **Ubuntu Touch 24.04-1.x**, packaged as a `click` for **arm64** — the Pixel 3a (`sargo`) and other arm64 devices on the current framework.

> **If you downloaded v1.0.0, discard it.** Its package was a gzipped tarball, which is the pre-0.4 click container that `click install` refuses; it could not install on any device. v1.0.1 is the same application in the correct, Debian-format click. v1.0.0 has been withdrawn.

## Install

```sh
adb push protonvpn.ut_1.0.1_arm64.click /tmp/
adb shell 'pkcon install-local --allow-untrusted /tmp/protonvpn.ut_1.0.1_arm64.click'
```

Verify it first if you like — the attached `SHA256SUMS` covers the attached click, and the build is reproducible:

```sh
sha256sum -c SHA256SUMS
```

## What it does

* **Proton sign-in** over SRP-6a with TOTP two-factor, token refresh and a stored session.
* **Server list** from Proton's VPN API: grouped by country, with load, city, status and plan-tier filtering; quick connect picks by Proton's own score.
* **WireGuard** on both backends: the kernel module where the device has one, and a bundled `wireguard-go` driven over the UAPI socket where it does not — the normal case on Halium kernels.
* **Full tunnel** with DNS takeover, an optional kill switch, IPv4-only or dual-stack, and selectable port.
* **Import** WireGuard `.conf` files downloaded from the Proton account page — a path that needs no API access at all.
* **Lomiri UI**: home, server list, sign-in, import, settings.

## Verified

Against Proton's live API, without an account (`tools/live_probe.py`): the client identity is accepted, `/auth/info` answers and **its PGP signature verifies** against Proton's pinned fingerprint, the SRP handshake reaches the credential check (wrong password → `8002`), and the VPN endpoints are routed and gated as expected.

225 automated tests pass, including RFC 8032 / RFC 7748 vectors, a GnuPG-produced cleartext signature, the live signed modulus, the routing/DNS/kill-switch command plan, the sudo wrapper, the click container format and byte-identical rebuilds.

## Known limits

* WireGuard over UDP only (no WireGuard-TLS/TCP), so networks that block all UDP will not connect.
* No split tunnelling, NetShield, port forwarding or always-on VPN.
* Full tunnel by default: LAN hosts are unreachable while connected.
* Unsigned click: sideload with `--allow-untrusted`.
* **Not yet exercised on hardware**: signing in with a real account, actual tunnel bring-up (`/dev/net/tun`, `iptables`, `sudo` tickets) and Lomiri rendering. `docs/TESTPLAN.md` lists the on-device checks in order.

Proton VPN is a trademark of Proton AG. This is an independent client speaking Proton's API; not affiliated with or endorsed by them. GPL-3.0-or-later.
