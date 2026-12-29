# Changelog

## 1.0.0 - 2026-12-28

First release: a Proton VPN client for Ubuntu Touch 24.04-1.x, packaged as a
`click` for arm64 (Pixel 3a and other supported devices).

### Added

* Proton sign-in over SRP-6a with TOTP two-factor support, token refresh and a
  stored session (`src/protonvpn/srp.py`, `bcrypt_pw.py`, `api.py`).
* Verification of Proton's PGP-signed SRP modulus, implemented from scratch
  (Ed25519 + the OpenPGP subset needed) because a click cannot use GnuPG.
* Server list from Proton's API, grouped by country, with load, city, status and
  tier filtering; quick connect picks by Proton's own score.
* WireGuard connections on both backends: kernel WireGuard where the device has
  it, and a bundled `wireguard-go` driven over the UAPI socket where it does not
  (which is the norm on Halium/Ubuntu Touch kernels).
* Full-tunnel routing, DNS replacement and an optional kill switch, generated as
  a testable command plan (`netplan.py`) and applied by a small root helper.
* Import of WireGuard `.conf` files downloaded from the Proton account page.
* Lomiri UI: home, server list, sign-in, import and settings pages.
* Identity negotiation: Proton retires client versions, so the app walks a
  fallback list, remembers what worked, and lets the version be pinned by hand.

### Verified against Proton's live API

`tools/live_probe.py` checks, without an account, that the client identity is
accepted, that the signed modulus verifies, that the SRP handshake reaches the
credential check, and that the VPN endpoints are routed. All four passed at
release.
