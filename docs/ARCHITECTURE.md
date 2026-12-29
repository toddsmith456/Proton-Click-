# Architecture

## Why this is not a straight port of the desktop app

Proton's Linux GUI client (`proton-vpn-gtk-app`) is Python with GTK4, and it does
not talk to the network directly:

```
GTK4 UI ──> proton-vpn-api-core ──> NetworkManager (D-Bus) ──> tun device, routes, DNS
                     │
                     └──> local-agent (root daemon, Unix socket) ──> WireGuard / OpenVPN
```

Every one of those seams is closed on Ubuntu Touch:

| Desktop app relies on | On Ubuntu Touch |
| --- | --- |
| GTK4 + libadwaita | Not present; the platform UI toolkit is Qt 5.15 + Lomiri |
| NetworkManager's D-Bus API | A confined click's AppArmor policy does not grant it; the `networking` policy group explicitly excludes NM's control interface |
| A root daemon installed by the .deb | A click cannot install systemd units or write outside its sandbox |
| `proton-vpn-api-core` / `proton-core` from Proton's Python index | Internal packages, not on PyPI; a click cannot pip-install at run time |
| `networkmanager-openvpn`, NSS keyrings, polkit agents | Absent or unusable from inside a click |

So the port is a re-implementation against the same wire protocols, with the
privileged part collapsed into one `sudo`-invoked helper.

## What this app does instead

```
qml/ (Lomiri) ──PyOtherSide──> src/backend.py ──> engine.VPNController
                                                      │
                        ┌─────────────────────────────┼──────────────────────┐
                        │                             │                      │
               api.ProtonVPNClient            wireguard.build_*      privileged.HelperRunner
               (SRP, logicals, certs)        (config, keys)         (sudo, /usr/local/lib)
                        │                             │                      │
                 Proton REST API                       └──────────> helper_root.py (root)
                                                                          │
                                        netplan (routes, DNS, kill switch) + wguapi / wg
                                                                          │
                                                              proton0 tun, policy routing
```

* **`src/protonvpn/srp.py`** — Proton's SRP-6a variant. Note the deviations from
  RFC 5054 documented in the module: PMHash (4 × SHA-512), little-endian 256-byte
  integer encoding, bcrypt-derived `x`, and proofs over `A‖B‖K` / `A‖M‖K`.
* **`src/protonvpn/bcrypt_pw.py`** — bcrypt via libxcrypt through `ctypes`
  (Ubuntu Touch's Python has no `bcrypt` and no `crypt` module), with a complete
  pure-Python Blowfish/Eksblowfish fallback. Both are pinned to published vectors
  and to libxcrypt itself.
* **`src/protonvpn/x25519.py`** — RFC 7748 X25519 in ~60 lines of integer math,
  so no compiled crypto dependency is needed for WireGuard keys.
* **`src/protonvpn/pgp.py`** + **`src/protonvpn/ed25519.py`** — signature
  verification for Proton's signed SRP modulus. RFC 8032 Ed25519 plus the slice
  of OpenPGP needed to check a cleartext-signed block: armour with its CRC-24,
  packets, v4 fingerprints, EdDSA signatures. The pinned key and fingerprint are
  the ones Proton's own client ships. This replaces `python-gnupg`, which a click
  cannot have.
* **`src/protonvpn/transport.py`** — also negotiates the client identity: Proton
  retires `x-pm-appversion` values without notice, so a 5003 walks a short
  fallback list and the winner is stored for the next launch.
* **`src/protonvpn/netplan.py`** — pure function that turns (device capabilities,
  tunnel config, settings) into an ordered list of `ip`/`iptables` commands plus a
  rollback list. This is the part most likely to take someone's networking away,
  so it is entirely unit-tested and the helper only executes it.
* **`src/protonvpn/wguapi.py`** — the WireGuard userspace line protocol, so
  `wireguard-go` can be configured and queried without the `wg` binary.
* **`src/protonvpn/privileged.py`** — the client half of `sudo`: installs the
  helper to `/usr/local/lib/protonvpn-ut` as root, verifies that copy is
  root-owned and not group/world writable, pipes the password over stdin only.

## Privilege model

Ubuntu Touch's `sudo` accepts the phablet user's password, which is the device
unlock PIN/passphrase. There is no polkit agent a click can use, and no way for a
click to hold a capability. Two published Ubuntu Touch VPN apps solve this the
same way - an `unconfined` click template plus `sudo` - which is the model
adopted here:

1. The app (unconfined AppArmor template) asks for the device password.
2. `sudo -S` runs `/usr/local/lib/protonvpn-ut/helper_root.py` with a JSON
   request on stdin.
3. The helper probes capabilities, builds the plan with `netplan`, executes it,
   and writes its state to `/run/protonvpn-ut/state.json` (root-owned, 0600) so a
   teardown works even if the app was killed.
4. `down` is written to be tolerant: every kernel step is `|| true`, so a
   half-broken tunnel still tears down cleanly.

## Routing

The scheme is wg-quick's, which avoids the classic "the tunnel routes its own
transport" deadlock without an exclude route:

```
wg set proton0 fwmark 51820
ip rule add not fwmark 51820 table 51820
ip rule add table main suppress_prefixlength 0
ip route add default dev proton0 table 51820
```

WireGuard stamps its own packets with the mark, so they keep using the physical
default route while everything else goes into the tunnel. DNS is replaced in
`/etc/resolv.conf` (with the previous file, or symlink target, restored on
disconnect). The optional kill switch adds the standard wg-quick reject rule:

```
iptables -I OUTPUT ! -o proton0 -m mark ! --mark 51820 -m addrtype ! --dst-type LOCAL -j REJECT
```

## Data flow of a connect

1. `engine.connect()` picks a server (`pick_best_server` by Proton's score, or
   the one the user tapped).
2. The WireGuard key pair is loaded, or generated and registered with Proton
   (`/vpn/v1/certificate`). Keys are reused for 7 days to avoid hammering the API.
3. `build_wireguard_config` produces a `WireGuardConfig`, rendered three ways:
   `wg setconf` text (kernel backend), UAPI request (userspace backend), and a
   wg-quick `.conf` (export).
4. The helper brings the tunnel up; `poll_status` then reads handshake and byte
   counters every 5 s from whichever backend is in use.

## Where a straight port would have needed root

Split tunnelling, NetShield and port forwarding all need per-connection firewall
reconfiguration and (for split tunnelling) process inspection. They are out of
scope here; see `docs/LIMITATIONS.md`.
