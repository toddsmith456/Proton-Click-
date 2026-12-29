# Installing on a Pixel 3a (Ubuntu Touch 24.04-1.x)

## 1. Prepare the phone

1. Ubuntu Touch must be installed and booting on the device (Pixel 3a / "sargo"
   or 3a XL / "bonito").
2. Enable developer mode and SSH:
   `Settings -> About -> Developer mode -> Enable` and
   `Settings -> System -> Developer mode -> SSH` (or set a password for the
   `phablet` user with `passwd` in Terminal).
3. Make sure you know the device PIN/passphrase: the app will ask for it once
   when it needs to configure the tunnel.

## 2. Install the click

### From a computer (adb)

```sh
adb push build/protonvpn.ut_1.0.1_arm64.click /tmp/
adb shell
```

Then on the phone:

```sh
pkcon install-local --allow-untrusted /tmp/protonvpn.ut_1.0.1_arm64.click
```

`--allow-untrusted` is needed because the click is not signed by OpenStore.
Sideloaded, unsigned clicks install fine; OpenStore would require a signing key.

### From a computer (SSH + clickable)

```sh
clickable build --arch arm64 --framework ubuntu-touch-24.04-1.x
clickable install --arch arm64 --ssh phablet@<phone-ip>
clickable launch  --arch arm64 --ssh phablet@<phone-ip>
clickable logs    --arch arm64 --ssh phablet@<phone-ip>
```

### Manually, with nothing but scp

```sh
scp build/protonvpn.ut_1.0.1_arm64.click phablet@<phone-ip>:/tmp/
ssh phablet@<phone-ip> 'pkcon install-local --allow-untrusted /tmp/protonvpn.ut_1.0.1_arm64.click'
```

## 3. Check the framework matches

A click built for `ubuntu-touch-24.04-1.x` will be refused by a 20.04 device
(and vice versa) - that is by design on Ubuntu Touch. If installation fails with
a framework error, rebuild for the right one:

```sh
python3 tools/build_click.py --arch arm64 --framework ubuntu-sdk-20.04
```

This project's support statement is 24.04-1.x, which is what the Pixel 3a runs.

## 4. First run

1. Open **Proton VPN** from the app drawer.
2. Sign in with a Proton account (or skip and use *Import*).
3. Tap **Quick connect**. The phone asks for the device password - the PIN or
   passphrase you unlock it with. This is Ubuntu Touch's `sudo`.
4. Verify: `https://protonvpn.com/what-is-my-ip-address` should show a Proton IP.
5. Tap **Disconnect** when done.

## Troubleshooting

| Symptom | Meaning / fix |
| --- | --- |
| "This version of the app is no longer supported" on sign-in | Proton retired the client version the app identifies as. Set a newer one in **Settings -> Client version** (e.g. `4.22.0`, or whatever current Proton ships). The import path works meanwhile. |
| "Ubuntu Touch needs your device password…" | Normal on first privileged action. Enter the device PIN/passphrase, not your Proton password. |
| "That password was not accepted" | `sudo` rejected it. If you unlock the phone by swiping (no password set), set one in **Settings -> Security**. |
| "this device has no usable WireGuard implementation" | Neither kernel WireGuard nor the bundled userspace binary worked. Check `Settings -> Check device support`; the JSON tells you which part is missing. |
| Tunnel comes up but nothing loads | Try **Settings -> IPv6 inside the tunnel** off, and a different port (443 or 51820). |
| Local network hosts unreachable while connected | Expected with a full tunnel: everything, including LAN, goes through the VPN. |
| App closes and the VPN goes down with it | The tunnel is torn down on exit by design; there is no always-on mode. |

Logs: the app writes no log by default. Reproduce with `clickable logs` or run
the helper manually:

```sh
sudo python3 /usr/local/lib/protonvpn-ut/helper_root.py probe
sudo cat /var/log/protonvpn-ut.log
```
