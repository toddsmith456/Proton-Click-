# Building

Two paths, same output.

## Without clickable (no LXD, no Docker, any machine with Python 3)

```sh
python3 tools/fetch_wireguard_go.sh          # only if src/vendor is empty
python3 tools/build_click.py --arch arm64 --framework ubuntu-touch-24.04-1.x
python3 tools/verify_click.py build/protonvpn.ut_1.0.1_arm64.click --arch arm64
```

`build_click.py` writes `build/protonvpn.ut_<version>_<arch>.click`: a gzipped
tar containing `manifest.json`, `control`, the desktop entry, the AppArmor
manifest and the application tree, with `@CLICK_ARCH@`, `@CLICK_FRAMEWORK@` and
`@APPARMOR_POLICY@` substituted. Architecture-specific bits (the userspace
WireGuard binary) are selected automatically.

Architectures: `arm64` (Pixel 3a and every current 24.04-1.x device), `armhf`
(32-bit ports, needs its own click anyway), `amd64` (only useful for testing the
Python half on a desktop).

## With clickable

```sh
clickable build --arch arm64
```

`clickable.yaml` sets `builder: custom`, so clickable runs the same
`tools/build_click.py` inside its container. You still need the LXD image for the
framework; `clickable` will fetch it.

## Tests

```sh
python3 -m pytest -q            # everything
python3 -m pytest tests/test_netplan.py -q
```

`pytest.ini` puts `src/` on the path; no installation step is needed. One test
(`test_pure_python_matches_libcrypt_on_random_inputs`) is skipped if the host's
libcrypt cannot produce `$2y$` hashes.

## Live login check

Verifies the SRP implementation against Proton's real API. Needs a Proton
account; nothing is stored.

```sh
python3 tools/live_login_check.py you@proton.me
```
