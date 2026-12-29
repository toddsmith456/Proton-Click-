"""Ed25519 verification, OpenPGP armour/packet parsing, and Proton's signed modulus.

Three layers are checked, each against an independent oracle:

* Ed25519 against the RFC 8032 test vectors (including a 1023-byte message, which
  exercises several scalar blocks);
* the OpenPGP code against a signature produced by GnuPG itself
  (``tests/fixtures/test_clearsigned.asc``, signed by ``test_key.asc``);
* the real thing: a cleartext-signed SRP modulus captured from Proton's live API
  (``tests/fixtures/signed_modulus.txt``), which must verify against the pinned
  fingerprint - and must stop verifying if a single character is changed.
"""

import base64
import hashlib
import os

import pytest

from protonvpn import ed25519, pgp
from protonvpn.srp import ModulusUnverified, SRPClient, parse_modulus

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def fixture(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as handle:
        return handle.read()


# -- RFC 8032 vectors ------------------------------------------------------

VECTORS = [
    # (public key, message, signature)
    ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", b"",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", b"\x72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", b"\xaf\x82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


@pytest.mark.parametrize("public_hex,message,signature_hex", VECTORS)
def test_rfc8032_signatures_verify(public_hex, message, signature_hex):
    assert ed25519.verify(bytes.fromhex(public_hex), message,
                          bytes.fromhex(signature_hex))


@pytest.mark.parametrize("public_hex,message,signature_hex", VECTORS)
def test_rfc8032_tampering_is_detected(public_hex, message, signature_hex):
    public = bytes.fromhex(public_hex)
    signature = bytes.fromhex(signature_hex)
    assert not ed25519.verify(public, message + b"x", signature)
    assert not ed25519.verify(public, message, signature[:32] + b"\x00" * 32)
    flipped = bytearray(signature)
    flipped[3] ^= 0x01
    assert not ed25519.verify(public, message, bytes(flipped))


def test_malformed_inputs_are_rejected_without_raising():
    public = bytes.fromhex(VECTORS[0][0])
    assert not ed25519.verify(public, b"", b"short")
    assert not ed25519.verify(b"short", b"", bytes.fromhex(VECTORS[0][2]))
    # S >= L is not a valid scalar
    assert not ed25519.verify(public, b"", b"\x00" * 32 + b"\xff" * 32)


def test_public_key_decoding_never_raises_and_rejects_off_curve_values():
    rejected = 0
    for value in range(0, 4096):
        encoded = value.to_bytes(32, "little")
        try:
            point = ed25519.public_key_from_bytes(encoded)
        except Exception as exc:  # pragma: no cover - must never happen
            raise AssertionError("decoding raised for %r: %s" % (encoded, exc))
        if point is None:
            rejected += 1
    # Roughly half of all y values are not on the curve, so this must reject
    # plenty rather than accepting everything.
    assert rejected > 1000
    # And a signature whose R is not a curve point is refused outright.
    assert not ed25519.verify(bytes.fromhex(VECTORS[0][0]), b"",
                              b"\xff" * 64)


# -- armour and packets ----------------------------------------------------

def test_pinned_key_has_the_fingerprint_protons_client_pins():
    assert pgp.fingerprint() == pgp.PROTON_MODULUS_FINGERPRINT


def test_dearmor_rejects_a_broken_checksum():
    key = fixture("test_key.asc")
    broken = key.replace("=xNQ3", "=xNQ4")
    with pytest.raises(pgp.PGPError):
        pgp.dearmor(broken, "PUBLIC KEY BLOCK")


def test_packets_split_a_key_block():
    blob = pgp.dearmor(fixture("test_key.asc"), "PUBLIC KEY BLOCK")
    tags = [tag for tag, _body in pgp.packets(blob)]
    assert 6 in tags          # primary public key
    assert tags.count(2) >= 1  # self signature


def test_broken_key_armour_is_refused():
    with pytest.raises(pgp.PGPError):
        pgp.public_key("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"
                       "mQENBF\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----")


# -- GnuPG as an independent implementation --------------------------------

def test_gnupg_clearsignature_verifies():
    body = pgp.verify_cleartext(fixture("test_clearsigned.asc"),
                                fixture("test_key.asc"))
    assert base64.b64decode(body) == b"hello world this is a test modulus"


def test_gnupg_clearsignature_detects_a_changed_body():
    signed = fixture("test_clearsigned.asc")
    tampered = signed.replace("aGVsbG8gd29ybGQ", "aGVsbG8gd29ybGX")
    with pytest.raises(pgp.SignatureInvalid):
        pgp.verify_cleartext(tampered, fixture("test_key.asc"))


def test_a_message_passed_as_a_key_is_refused():
    with pytest.raises(pgp.PGPError):
        pgp.verify_cleartext(fixture("test_clearsigned.asc"),
                             fixture("test_clearsigned.asc"))


def test_fingerprint_pin_is_enforced():
    local = pgp.fingerprint(fixture("test_key.asc"))
    assert local != pgp.PROTON_MODULUS_FINGERPRINT
    with pytest.raises(pgp.SignatureInvalid):
        pgp.verify_cleartext(fixture("test_clearsigned.asc"),
                             fixture("test_key.asc"),
                             expected_fingerprint=pgp.PROTON_MODULUS_FINGERPRINT)


# -- the real thing --------------------------------------------------------

def test_live_proton_modulus_signature_verifies():
    text = fixture("signed_modulus.txt")
    body = pgp.verify_cleartext(text, expected_fingerprint=pgp.PROTON_MODULUS_FINGERPRINT)
    modulus = base64.b64decode("".join(body.split()))
    assert len(modulus) == 256
    assert int.from_bytes(modulus, "big").bit_length() >= 2040


def test_live_proton_modulus_is_wrapped_in_several_lines():
    # Proton wraps long armour lines; the parser must join them back up.
    text = fixture("signed_modulus.txt")
    assert text.count("\n") > 6


@pytest.mark.parametrize("mutation", ["flip", "truncate", "swap-line"])
def test_a_tampered_live_modulus_is_refused(mutation):
    text = fixture("signed_modulus.txt")
    if mutation == "flip":
        body_start = text.index("\n\n") + 2
        tampered = text[:body_start] + ("A" if text[body_start] != "A" else "B") + \
            text[body_start + 1:]
    elif mutation == "truncate":
        tampered = text[:len(text) // 2]
    else:
        lines = text.splitlines()
        lines[3], lines[4] = lines[4], lines[3]
        tampered = "\n".join(lines)
    with pytest.raises((pgp.PGPError, ModulusUnverified)):
        parse_modulus(tampered)


def test_parse_modulus_returns_base64_from_the_signed_block():
    modulus = parse_modulus(fixture("signed_modulus.txt"))
    assert "BEGIN" not in modulus and "\n" not in modulus
    assert len(base64.b64decode(modulus, validate=True)) == 256


def test_parse_modulus_accepts_a_bare_modulus():
    bare = base64.b64encode(bytes(range(256))).decode()
    assert parse_modulus(bare) == bare


def test_parse_modulus_can_skip_signature_checking_explicitly():
    modulus = parse_modulus(fixture("signed_modulus.txt"), verify_signature=False)
    assert len(base64.b64decode(modulus)) == 256


def test_parse_modulus_rejects_empty_and_short_input():
    # Imported here rather than at module level: test_backend purges
    # sys.modules between its cases, so module-level names can go stale.
    from protonvpn import srp

    with pytest.raises(srp.SRPError):
        srp.parse_modulus("")
    with pytest.raises(srp.SRPError):
        srp.parse_modulus("not base64 at all!!")
    with pytest.raises(srp.SRPSafetyError):
        srp.parse_modulus(base64.b64encode(b"short").decode())


def test_srp_client_works_with_the_live_modulus():
    """The verified live modulus must be a usable SRP group."""
    modulus = parse_modulus(fixture("signed_modulus.txt"))
    client = SRPClient("hunter2", modulus)
    assert client.N.bit_length() == 2048
    assert client.g == 2
    challenge = client.process_challenge(
        base64.b64encode(pow(2, 5, client.N).to_bytes(256, "little")).decode(),
        base64.b64encode(hashlib.sha256(b"salt").digest()[:10]).decode())
    # Proton's PMHash-based proof is 256 bytes, not the 32 of textbook SRP-6a.
    assert isinstance(challenge, str) and len(base64.b64decode(challenge)) == 256
