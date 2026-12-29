# Third-party notices

This click bundles or derives from the following third-party work. No Proton AG
code is included, and no Proton AG binaries are redistributed.

## wireguard-go (bundled binary)

* Files: `src/vendor/wireguard-go-arm64`, `src/vendor/wireguard-go-amd64`
* Upstream: https://github.com/WireGuard/wireguard-go, commit
  `b3bc704ef0ee21a36298601a9e1e5ff90377ac52`
* Licence: MIT
* Built by `tools/fetch_wireguard_go.sh` with `CGO_ENABLED=0` (fully static),
  `GOARCH` set per target. It is run as a separate process, unmodified, to
  provide a userspace WireGuard implementation on devices whose kernel predates
  the in-tree WireGuard module.

## Blowfish initialisation constants (`src/protonvpn/blowfish_tables.py`)

* The values are the first 1042 32-bit words of the fractional part of pi, as
  specified by Bruce Schneier's Blowfish paper. The table was extracted from
  passlib (BSD-3-Clause, https://foss.heptapod.net/python-libs/passlib) and is
  verified in `tests/test_bcrypt.py` against both published bcrypt test vectors
  and libxcrypt.

## ISO 3166-1 country names (`src/protonvpn/country_names.py`)

* Generated from the public ISO 3166-1 dataset as published in
  https://github.com/lukes/ISO-3166-Countries-with-Regional-Codes
  (Creative Commons Attribution-ShareAlike 4.0). Only the code -> English-name
  mapping is used.

## Proton's SRP modulus key

`src/protonvpn/pgp.py` carries a copy of Proton's public key for the SRP modulus
(and its fingerprint), taken verbatim from the `SRP_MODULUS_KEY` /
`SRP_MODULUS_KEY_FINGERPRINT` constants in Proton's `python-proton-core`
(GPL-3.0). It is a public key: publishing it is the point of it. It is used
solely to verify signatures on Proton's `/auth/info` answers.

## Protocol references

The following were read to establish wire formats; no code was copied from them
into this repository, and where behaviour is mirrored it is attributed in the
relevant module docstring:

* Proton AG `python-proton-core` and `python-proton-vpn-api-core` (GPL-3.0) -
  SRP variant, API routes, `x-pm-appversion` format, WireGuard client
  addressing.
* `wg(8)` and the WireGuard UAPI protocol description - userspace
  configuration socket format.
* "WireGuard for Ubuntu Touch" (`Gloomydemin/Wireguard_UT`, MIT) and
  "OpenConnect for Ubuntu Touch" (GPL-3.0) - confirmation that the
  `unconfined` click template plus `sudo` is the workable privilege model on
  Ubuntu Touch, and that a userspace WireGuard binary is needed on Halium
  kernels. The implementation in this repository is independent.

## Qt / Lomiri

Runtime libraries (Qt 5.15, Lomiri.Components, PyOtherSide) are provided by the
Ubuntu Touch framework and are not bundled here.
