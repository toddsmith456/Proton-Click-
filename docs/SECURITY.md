# Security notes

This app asks for something unusual - the device password, so that it can run a
root helper - so it is worth being explicit about what that means.

## What the app can and cannot do

* The only code that runs as root is `src/helper_root.py`. It accepts exactly
  four actions (`probe`, `up`, `down`, `status`), reads a JSON request on stdin,
  never uses a shell, and never takes a password as an argument.
* Before every privileged run the app checks that the installed copy at
  `/usr/local/lib/protonvpn-ut/helper_root.py` is owned by root and is not
  group- or world-writable. If another app on the device could edit that file,
  root would be handed to it; the check refuses to run in that case.
* The password is written to `sudo`'s stdin only. It is never placed in argv,
  never written to disk, never logged, and is dropped from memory after a failed
  attempt (`helper.forget_password()`), on sign-out, and when you press "Forget"
  in the password dialog. The rest of the session keeps it in memory only,
  because Ubuntu Touch's sudo ticket times out and re-prompting on every
  counter refresh would be unusable.
* Leaving the app running in the background is not required: the tunnel is
  system state, not app state.

### The honest caveat

Ubuntu Touch gives a click no finer-grained privilege channel than this. A user
who types their PIN into this app is trusting it to use root only for VPN
configuration. Everything that touches root is in `src/helper_root.py` and
`src/protonvpn/netplan.py`; both are short and worth reading before you install.
If you would rather not, the "import a configuration" path needs no root at all
until the moment you connect.

## Secrets at rest

| Secret | Where | Protection |
| --- | --- | --- |
| Proton session (UID, access + refresh token) | `~/.local/share/protonvpn.ut/session.json` | mode 0600, app-private directory (0700). Not encrypted: there is no keyring available to a click, and a hard-coded key would be theatre. Signing out deletes the file. |
| WireGuard private key | `~/.local/share/protonvpn.ut/wireguard-key.json` | mode 0600; deleted on sign-out. |
| Imported profiles (contain a private key) | `~/.local/share/protonvpn.ut/imported/*.conf` | mode 0600. |
| Device password | memory only | never persisted |
| Root-helper state | `/run/protonvpn-ut/state.json` | root-owned 0600, in tmpfs |

Anyone with root on the device (or with a copy of the user's home directory) can
read the session tokens; Proton's tokens are revocable from the account page.

## The password never goes to Proton

Sign-in uses SRP-6a: the password is bcrypt-hashed with a server-provided salt,
then used as a verifier exponent locally. Only `ClientEphemeral` and
`ClientProof` are sent. The server proves itself back (`ServerProof`), and the
app refuses to accept a session if that proof does not verify.

## What the app sends, and to whom

* `vpn-api.proton.me` (falling back to `api.protonmail.ch`,
  `api.protonvpn.ch`) - login, server list, WireGuard key registration. Proton's
  own API hosts over normal TLS with the system CA store. No third-party
  analytics, no crash reporting, no update pings.
* WireGuard traffic to the server you chose, from the endpoint in the config.
* Nothing else. The app does not contact any host of its own, and there is no
  telemetry code in the repository.

## Threat model notes

* **Malicious network**: the tunnel is authenticated by WireGuard's own
  cryptography and the API is protected by TLS. TLS is not the last line,
  though: SRP is only safe against a man-in-the-middle if the *modulus* is
  authentic, because the modulus decides the group the password is hashed into.
  Proton therefore signs it, and this client verifies that signature against
  Proton's pinned fingerprint (`248097092b458509c508dac0350585c4e9518f26`)
  using its own Ed25519 and OpenPGP code, with no GnuPG involved. If the
  signature does not verify, sign-in stops and the password is never used.
  What such an attacker could still do is serve a *bogus server list*, so you
  might connect to a machine of their choosing - but the password stays out of
  reach.
* **Malicious app on the same device**: prevented from hijacking the helper by
  the ownership check above; cannot read the app's 0600 files without root.
* **Lost device**: session tokens are readable with physical access; revoke them
  from account.proton.mx if the device is lost.

## Reporting

This is an independent project with no security team behind it. If you find a
problem, open an issue describing it without exploit details, or write to the
maintainer address in `manifest.json.in`.
