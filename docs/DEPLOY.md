# Publishing this repository

## Repository

`git@github.com:toddsmith456/Proton-Click-.git` (branch `main`).

## Deploy key

Pushes are made with a dedicated SSH deploy key rather than an account token, so
its access can be revoked by deleting one key. The public half is:

```
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMVoHsu1qyGgtQbIAnbvHfgXPEPyhgvYhnxruVVStakF proton-click deploy key (Arena agent)
```

Fingerprint: `SHA256:vf+bkg6d55/gHAymHJ5oz0o77ilW1tieqkzF7FIOG8s`

To enable pushes:

1. Open <https://github.com/toddsmith456/Proton-Click-/settings/keys>.
2. **Add deploy key**, title `Arena agent`, paste the key above.
3. Tick **Allow write access** (without this, the key can only read).
4. Save. No further action is needed on this side.

## Rebuilding the artefact

```sh
python3 tools/build_click.py --arch arm64 --framework ubuntu-touch-24.04-1.x --output dist/
python3 tools/verify_click.py dist/protonvpn.ut_1.0.0_arm64.click --arch arm64
(cd dist && sha256sum *.click > SHA256SUMS)
```

Builds are reproducible: archive and gzip timestamps come from
`SOURCE_DATE_EPOCH` (default 0), so rebuilding the same tree anywhere yields the
same bytes and the same SHA-256. CI enforces that - it rebuilds the click, `cmp`s
it against the committed one, and publishes the committed file, so the hash in
`dist/SHA256SUMS`, the hash in the release, and the hash you get after a local
build are all the same number.

The committed artefact in `dist/` is arm64 for `ubuntu-touch-24.04-1.x`, which is
what the Pixel 3a runs. `armhf` and `amd64` builds are produced by the same
script; release them separately if you need them, since a click's framework and
architecture are baked into its manifest.

## Continuous integration

`.github/workflows/build.yml` runs the test suite on every push and builds plus
verifies the click as a workflow artefact, so a broken build is visible without
anyone installing `clickable`.
