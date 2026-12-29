# Proton VPN for Ubuntu Touch

An unofficial, native Proton VPN client for Ubuntu Touch, packaged as a `.click`
for the Pixel 3a and other arm64 devices running **Ubuntu Touch 24.04-1.x**.

Sign in with a Proton account, pick a country or hit quick connect, and the app
builds a WireGuard tunnel to a Proton server and brings it up system-wide.

<p align="center"><img src="assets/logo.png" width="128" alt="app icon"></p>

## What it does

* **Proton account sign-in** using Proton's real login flow: SRP-6a over
  `/auth/info` + `/auth` (the password never leaves the device), TOTP two-factor
  codes, token refresh, and a stored session so you sign in once.
* **Server list from Proton's API** (`/vpn/v2/logicals`) grouped by country with
  live load, city, Secure Core / Tor / P2P badges, and tier filtering so free
  accounts only see what they can actually use.
* **One-tap connect** with WireGuard: key pair generated on the device, public
  key registered with Proton, configuration applied to the system.
* **Works without kernel WireGuard.** Ubuntu Touch's Halium kernels predate
  WireGuard's in-tree module, so the app ships `wireguard-go` as a userspace
  fallback and drives it over the WireGuard UAPI socket. If the device *does*
  have kernel WireGuard, that is used instead (faster).
* **Kill switch**, IPv4-only or dual-stack, port selection, "forget device
  password", live up/down counters.
* **Import configurations** downloaded from account.protonvpn.com - a supported
  path that needs no API access at all.

## What this is *not*

* It is **not** the official Proton client and is **not affiliated with Proton
  AG**. "Proton VPN" is their trademark; this is an independent client that
  speaks their published API.
* It is **not a line-for-line port** of Proton's GTK4 desktop app
  (`proton-vpn-gtk-app`). That application is Python + GTK4 + libadwaita, drives
  NetworkManager through a D-Bus service and a root daemon, and depends on a set
  of Proton-internal Python packages that are not on PyPI. None of that is
  available to a click app on Ubuntu Touch: a click cannot talk to
  NetworkManager's D-Bus API, cannot ship a systemd root daemon, and cannot use
  GTK4. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the two
  architectures side by side and exactly which features were re-implemented,
  dropped, or replaced.
* It does not implement: OpenVPN/IKEv2 protocols, split tunnelling, port
  forwarding, NetShield, Smart Reconnect, or always-on VPN. See
  [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Install

Prebuilt: grab `protonvpn.ut_1.0.1_arm64.click` from the
[latest release](https://github.com/toddsmith456/Proton-Click-/releases/latest)
and verify it against the `SHA256SUMS` attached there. (Ignore `v1.0.0`: that
package was in the pre-0.4 tarball container and cannot install. See
`CHANGELOG.md`.) Or build it yourself and follow this:

```sh
# on the phone, with developer mode enabled
adb push build/protonvpn.ut_1.0.1_arm64.click /home/phablet/
adb shell
# then, on the device:
pkcon install-local --allow-untrusted /home/phablet/protonvpn.ut_1.0.1_arm64.click
```

Or, if you use `clickable` and have SSH on the phone:

```sh
clickable build --arch arm64
clickable install   # copies it over and installs it
```

First launch asks nothing; when you connect, Ubuntu Touch will ask for your
device password (the PIN/passphrase you unlock the phone with) so the app can
configure the tunnel through `sudo`. There is no way around that: a click app has
no other route to root on Ubuntu Touch. See [docs/SECURITY.md](docs/SECURITY.md).

## Build

```sh
python3 tools/build_click.py --arch arm64 --framework ubuntu-touch-24.04-1.x
python3 tools/verify_click.py build/protonvpn.ut_1.0.1_arm64.click --arch arm64
python3 -m pytest -q          # 225 tests, no device required
```

`clickable build --arch arm64` also works; `clickable.yaml` delegates to the same
script so both paths produce an identical click.

## Status: what is verified, and what is not

This matters more than the feature list, so here is exactly what has been
checked and how. `docs/TESTPLAN.md` has the full inventory.

**Verified against Proton's live API** (`python3 tools/live_probe.py`, run
2026-12-28, no account needed):

* The client identity is accepted today: `linux-vpn-gui@5.30.0.0` gets through
  Proton's version gate. Proton retires versions silently - every version they
  have actually shipped for Linux (up to 4.22.0) is refused with `5003`, and
  anything from 5.2.0 upwards is accepted - so the app negotiates the identity
  itself and remembers what worked (`src/protonvpn/transport.py`).
* `/auth/info` answers, and **the SRP modulus signature verifies** against the
  fingerprint Proton's own client pins (`248097092b458509c508dac0350585c4e9518f26`).
  That check is implemented from scratch in `src/protonvpn/pgp.py` +
  `src/protonvpn/ed25519.py`, because a click cannot use GnuPG. A modulus that
  does not verify stops sign-in before the password is ever used.
* The full SRP handshake reaches Proton's credential check: with a deliberately
  wrong password the server answers `8002`, which it only does once it has
  parsed our `ClientEphemeral`, `ClientProof` and `SRPSession`.
* `/vpn/v2` and `/vpn/v2/logicals` are routed and gated exactly as the app
  expects (`401` without a token), and `/vpn/v2/clientconfig` - which is public -
  returns the WireGuard port list the app ships as its default, unchanged.

**Verified by 225 automated tests** (`python3 -m pytest -q`), including:

* bcrypt against libxcrypt and published vectors; PMHash; SRP-6a against an
  independently written server, including proof exchange and session key; the
  live signed modulus as a fixture.
* Ed25519 against RFC 8032 vectors; the OpenPGP layer against GnuPG's own
  cleartext signature; tampering detection at every level.
* X25519 against all RFC 7748 vectors; WireGuard config building and `.conf`
  parsing; the whole routing/DNS/kill-switch plan; the UAPI protocol over a real
  unix socket; the API client's error mapping; the controller state machine; the
  sudo wrapper (password never in argv); every PyOtherSide event.
* The click artefact: manifest, hooks, AppArmor policy version, desktop entry,
  ELF architecture of the bundled binary, no secrets, no `.pyc` files.
* QML: `qmllint` reports no syntax errors (Lomiri is not installed here, so
  imports cannot be resolved - only the syntax is proven).

**Not verified here, because it needs the phone:**

* Signing in with a real account, and therefore the server-side acceptance of
  our SRP proof (the exchange is structurally accepted; only a valid account can
  confirm the proof itself).
* Bringing a tunnel up for real: `/dev/net/tun`, the kernel module or
  `wireguard-go`, `iptables`, and Ubuntu Touch's `sudo` ticket behaviour.
* QML rendering under Lomiri and the content-hub import dialog.

`docs/TESTPLAN.md` lists the exact on-device checks to do first.

## Layout

| Path | What it is |
| --- | --- |
| `qml/` | Lomiri UI: home, server list, sign-in, import, settings, password dialog |
| `src/backend.py` | PyOtherSide bridge - one function per UI action, work on a worker thread |
| `src/protonvpn/` | Everything else: SRP, bcrypt, X25519, API client, WireGuard config, routing plan, UAPI, storage, controller |
| `src/helper_root.py` | The only code that runs as root, invoked through `sudo` |
| `src/vendor/` | `wireguard-go` built for arm64/amd64 |
| `tools/` | Build, verify, live-probe, live-login and binary-fetch scripts |
| `dist/` | The built click and its SHA256 checksum |
| `tools/build_click.py` | Builds the click: a Debian archive with `Click-Version: 0.4`, manifest in the control tarball, md5sums, reproducible |
| `docs/` | Architecture, install, build, security, limitations, test plan, deploy notes |
| `tests/` | 225 tests; `pytest -q` |

## Licence

GPL-3.0-or-later (see `LICENSE`). Third-party components are listed in
`THIRD_PARTY_NOTICES.md`.
