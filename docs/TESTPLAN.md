# Test plan and what has actually been verified

227 automated tests, all passing on a plain Debian/Ubuntu machine with Python
3.13 and no device:

| Suite | Tests | What it pins down |
| --- | --- | --- |
| `test_pgp.py` | 26 | Ed25519 against the RFC 8032 vectors (including tamper and off-curve cases); OpenPGP armour CRC-24, packet splitting, v4 fingerprint; a cleartext signature made by **GnuPG itself** must verify and a one-character change must not; and the live Proton signed modulus (captured 2026-12-28) must verify against the pinned fingerprint, decode to a 2048-bit group, and be rejected after any tampering |
| `test_bcrypt.py` | 11 | Published bcrypt vectors; the pure-Python fallback byte-for-byte against libxcrypt over 40 lengths; 72-byte truncation; salt format; bcrypt's base64 alphabet |
| `test_srp.py` | 17 | PMHash; `hash_password` against an independent derivation; the whole SRP-6a exchange against a separately written server implementation (proofs and session key), for six password shapes including 71/72/73 bytes and non-ASCII; safety checks (`B ≡ 0`, short modulus, tampered server proof) |
| `test_x25519.py` | 7 | All RFC 7748 vectors including the 1000-iteration one; clamping; DH agreement over random pairs |
| `test_wireguard.py` | 27 | Logical-server parsing, tier filtering, quick-connect choice, Secure Core/exit-country handling; config building (ports, dual stack, domain fallback, offline servers); `.conf` import including *rejection* of `PostUp`/`PreUp` hooks and malformed addresses; round-trip render/parse |
| `test_netplan.py` | 28 | The generated command plan, command by command: interface creation on both backends, fwmark policy routing, endpoint pinning, IPv6 on/off, DNS write+restore, kill-switch rules and their absence without iptables, rollback ordering, `wg show dump` parsing |
| `test_wguapi.py` | 14 | UAPI request encoding (hex keys, replace flags, allowed IPs), error translation, and a real unix-socket round trip against a fake interface, plus statistics parsing |
| `test_api.py` | 29 | Headers/client identity, identity negotiation on 5003, error-code mapping (8002/8003/9001/5002/5003/401/429), host failover on 5xx, network failure, SRP payload contents against the live signed modulus, refusal of a tampered modulus before any proof is computed, 2FA challenge and completion, refresh, logicals v2→v1 fallback, certificate registration fallback |
| `test_controller.py` | 34 | Settings/session/profile storage and file modes, corrupt-state recovery; the sudo wrapper (password never in argv, only on stdin, prompt/reject detection, trusted-copy check, install path); the connect/disconnect/poll state machine, kill-switch and port settings propagation, imported-profile connect, error mapping to UI kinds |
| `test_packaging.py` | 20 | Builds the click for arm64 and amd64 with the real builder and inspects the container it produces (ar archive, `Click-Version: 0.4`, `_click-binary` marker, control/manifest agreement, md5sums covering every payload file, preinst), then runs the real verifier over the artefact: manifest substitution, AppArmor policy version, only the matching `wireguard-go` binary present, no tests/`.pyc`/docs, rejection of a pre-0.4 tarball or a click without its marker, refusal to package a stray private key, byte-identical rebuilds (with and without SOURCE_DATE_EPOCH), the verifier failing on a wrong architecture or framework, and the release workflow shipping the committed artefact rather than an unrelated rebuild |
| `test_backend.py` | 13 | Every PyOtherSide event the QML listens for, settings round-trip, version override, import validation, file reading, password slots, non-blocking behaviour |

Plus:

* `tools/verify_click.py` on the produced artefact: manifest/hooks/AppArmor
  policy version/desktop entry consistency, ELF architecture of the bundled
  binary, no `.pyc`, no private keys, no world-writable helper.
* `qmllint` (Qt 6) over every `.qml`: no syntax errors. The only diagnostics are
  the expected "cannot import Lomiri.Components" warnings, since Lomiri is not
  installed on the build machine.

## What still needs a phone

These cannot be automated here and must be checked on the Pixel 3a:

1. **Live sign-in with a real account.** `python3 tools/live_login_check.py
   <user>` performs the whole exchange and prints what Proton answered. Everything
   up to the credential check has already been verified against the live API
   (`tools/live_probe.py`, see below), including the modulus signature; what a
   real account adds is confirmation that the server accepts our SRP *proof*
   and that a session token comes back.
2. **Tunnel bring-up**, in this order:
   `Settings -> Check device support` (expect `kernel_wireguard: false`,
   `userspace_wireguard: true`, `iptables: /sbin/iptables`, `tun: true` on a
   Pixel 3a), then Quick connect, then
   `https://protonvpn.com/what-is-my-ip-address`.
3. **DNS inside the tunnel**: `cat /etc/resolv.conf` should show `10.2.0.1` while
   connected; `getent hosts proton.me` should resolve.
4. **Kill switch**: with the tunnel up, `sudo iptables -L OUTPUT -n -v` should
   show the reject rule; disconnecting should remove it.
5. **Teardown after a crash**: kill the app while connected, reopen it and
   disconnect; verify `ip rule show` and `ip route show table 51820` are clean and
   `/etc/resolv.conf` is restored.
6. **sudo behaviour**: first connect should prompt for the device PIN; a wrong
   PIN should produce a clear message and not crash; a correct PIN should be
   remembered for the session.
7. **Background/lifecycle**: leaving the app while connected, then returning,
   should keep the tunnel and refresh the counters.

## Against Proton's live API (already done here)

`python3 tools/live_probe.py` needs no account and checks the moving parts that
decay over time. Result on 2026-12-28:

```
identity gate
  ok    linux-vpn-gui@5.30.0.0 accepted in 1.01s (host https://vpn-api.proton.me)
signed modulus
  ok    signature verified against 248097092b458509, 2046-bit modulus
login path
  ok    reached the credential check and was refused (Incorrect username or password (code 8002))
vpn endpoints
  ok    /vpn/v2 is routed and gated (401)
  warn  /vpn/v2/clientconfig answered without a token
  ok    /vpn/v2/logicals?SecureCoreFilter=all&WithState=true is routed and gated (401)
```

Findings that changed the code:

* the version floor had moved far above the version Proton publishes (every
  `linux-vpn-gui@4.x` is refused), which is why identity negotiation exists;
* the modulus arrives PGP-signed, so parsing it as plain base64 would have
  produced a wrong group - a silent, total login failure. Parsing and
  verification were implemented and are now tested against Proton's real answer;
* the public `/vpn/v2/clientconfig` confirms the app's built-in WireGuard port
  list is still exactly `443, 88, 1224, 51820, 500, 4500`.

## Reproduce the local run

```sh
python3 -m pytest -q
python3 tools/live_probe.py
python3 tools/build_click.py --arch arm64
python3 tools/verify_click.py build/protonvpn.ut_1.0.0_arm64.click --arch arm64
for f in qml/*.qml qml/pages/*.qml; do qmllint "$f"; done
```
