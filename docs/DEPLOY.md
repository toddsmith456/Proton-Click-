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

## Releasing

`v1.0.0` was published by pushing the tag; the workflow in
`.github/workflows/release.yml` built, verified and attached the assets:

* <https://github.com/toddsmith456/Proton-Click-/releases/tag/v1.0.0>
* assets: `protonvpn.ut_1.0.1_arm64.click`, `SHA256SUMS`, `BUILD-INFO.txt`
* sha256 `a7133a7288f0d67ca7eb23ff2e4a8e0134bbc9b3f0d378cc98ee2d11fdab0492`
* `v1.0.0` was withdrawn: its package used the pre-0.4 tarball container and
  could not install. The workflow deletes that release when publishing a later
  tag, so nobody picks it up.

To cut the next one:

```sh
# bump the version in manifest.json.in and src/protonvpn/__init__.py, rebuild dist/
python3 tools/build_click.py --arch arm64 --framework ubuntu-touch-24.04-1.x --output dist/
(cd dist && sha256sum *.click > SHA256SUMS)
python3 -m pytest -q                       # includes the staleness guard
git commit -am "1.0.1" && git push
git tag -a v1.0.1 -m "..." && git push origin v1.0.1
```

If a release needs repairing without moving the tag, update the tag object
(`git tag -f -a … && git push --force origin v1.0.0`) or dispatch the workflow by
hand with the tag name as input; the workflow updates existing assets in place
and always ends published (`--draft=false`).

Two things the workflow deliberately does:

* it publishes the **committed** `dist/` click, not a fresh rebuild, so the hash
  in the tag, in `dist/SHA256SUMS` and in the release are the same number;
* it rebuilds anyway and reports whether the result is byte-identical, which is
  how the stale-`dist/` bug was caught. That report lands in `BUILD-INFO.txt`.

## Rebuilding the artefact

```sh
python3 tools/build_click.py --arch arm64 --framework ubuntu-touch-24.04-1.x --output dist/
python3 tools/verify_click.py dist/protonvpn.ut_1.0.1_arm64.click --arch arm64
(cd dist && sha256sum *.click > SHA256SUMS)
```

Builds are reproducible: archive and gzip timestamps come from
`SOURCE_DATE_EPOCH` (default 0), so rebuilding the same tree anywhere yields the
same bytes and the same SHA-256. CI enforces that - it rebuilds the click, `cmp`s
it against the committed one, and publishes the committed file, so the hash in
`dist/SHA256SUMS`, the hash in the release, and the hash you get after a local
build are all the same number.

A click is a **Debian archive**, not a tarball: `debian-binary`, `_click-binary`
(with `0.4`), `control.tar.gz` holding `control` + `manifest` + `md5sums` +
`preinst`, and `data.tar.gz` holding the app tree. `Click-Version: 0.4` in the
control file plus the marker is what makes `click install` and
`pkcon install-local` accept it. `tools/verify_click.py` checks all of that, and
refuses a pre-0.4 tarball with a message rather than passing it.

The committed artefact in `dist/` is arm64 for `ubuntu-touch-24.04-1.x`, which is
what the Pixel 3a runs. `armhf` and `amd64` builds are produced by the same
script; release them separately if you need them, since a click's framework and
architecture are baked into its manifest.

## Continuous integration

`.github/workflows/build.yml` runs the test suite on every push and builds plus
verifies the click as a workflow artefact, so a broken build is visible without
anyone installing `clickable`.
