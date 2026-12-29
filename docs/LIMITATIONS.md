# Limitations

## Not implemented

| Feature | Why |
| --- | --- |
| OpenVPN / IKEv2 | Ubuntu Touch's rootfs does not reliably ship `network-manager-openvpn` or `openvpn`, and a click cannot install them. WireGuard is Proton's default protocol and works everywhere, so it is the only one implemented. |
| Split tunnelling | Needs per-app routing (cgroup/netns) and a root daemon; out of scope for a click. |
| NetShield / ad blocking | Server-side feature toggled through a local agent the app cannot run. |
| Port forwarding (NAT-PMP) | Needs a client-side daemon and Proton's NAT-PMP gateway logic. |
| Always-on VPN / auto-connect at boot | Needs a system service; the tunnel lives only while the app manages it. |
| Smart Reconnect / network-change reconnect | Reconnect is manual (tap again). |
| FIDO2 as a second factor | Only TOTP codes are accepted. |

## Behaviour you should know about

* **The VPN is a full tunnel.** All traffic, including LAN traffic, goes through
  Proton's server. Local devices (printers, NAS, router UI) will be unreachable
  while connected.
* **The kill switch is best effort.** It is an iptables OUTPUT rule; it stops
  ordinary leaks, not a determined malicious app with root, and it does not
  survive a reboot with the tunnel gone.
* **DNS is replaced system-wide** by writing `/etc/resolv.conf` (restored on
  disconnect). If NetworkManager rewrites it mid-session on your device, DNS may
  bypass the tunnel until reconnect.
* **The device password is asked for** whenever `sudo`'s ticket has expired.
  That is Ubuntu Touch's privilege model, not a choice of this app.
* **IPv6 is off by default** because several carriers/handsets break IPv6 inside
  the tunnel; turn it on in Settings if your network is fine with it.
* **Client-version gate.** Proton rejects client versions it has retired
  (`Code 5003`). Measured on 2026-12-28, `linux-vpn-gui` must be >= 5.2.0 and
  every version Proton has actually published for Linux (4.22.0 and older) is
  refused. The app negotiates: it starts with a known-good identity, walks its
  fallback list if Proton has moved the floor again, and remembers the winner.
  You can also pin a version in Settings. If Proton changes their private API
  surface, this app can still break until it is updated.
* **No WireGuard-TLS / TCP fallback.** Proton's client config advertises
  `WireGuardTLS` and `WireGuardTCP`; this app only does plain WireGuard over UDP,
  because both variants need extra machinery (a TLS tunnel or a TCP proxy) that
  the userspace backend does not provide. On networks that block all UDP, the VPN
  will not connect.
* **Unsigned click.** OpenStore distribution requires a signing key and an app
  review; sideloading works without either.
