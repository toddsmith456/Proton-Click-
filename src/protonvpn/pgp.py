"""Just enough OpenPGP to verify Proton's signed SRP modulus.

Proton's API answers ``/auth/info`` with a *cleartext signed* modulus: the SRP
modulus, base64 encoded, wrapped in a PGP signed-message block signed by a key
whose fingerprint is pinned by Proton's own client.  Checking that signature is
what stops a hostile network - or a hostile API impersonator - from handing the
client a modulus of its choosing, which would let it recover the password.

The official client does this with python-gnupg.  A click app cannot depend on
``gpg``, so this module implements the small subset needed for verification:

* ASCII armour decoding (with the CRC-24 checksum enforced);
* OpenPGP packet splitting;
* v4 public-key packet parsing for Ed25519 keys, plus the v4 fingerprint;
* v4 signature packet parsing for EdDSA over SHA-256/384/512;
* the cleartext-signature canonicalisation rules from RFC 4880 section 7.1.

Nothing here creates signatures, handles secret keys, or supports encryption.
Keys that are not Ed25519 raise :class:`UnsupportedKey`; anything structurally
wrong raises :class:`PGPError`.
"""

from __future__ import annotations

import base64
import binascii
import hashlib

from .ed25519 import verify as ed25519_verify

__all__ = [
    "PGPError",
    "UnsupportedKey",
    "SignatureInvalid",
    "dearmor",
    "packets",
    "fingerprint",
    "public_key",
    "verify_cleartext",
    "parse_signed_message",
]

HASH_ALGOS = {2: "sha1", 8: "sha256", 9: "sha384", 10: "sha512", 11: "sha224"}
EDDSA = 22

#: The fingerprint of the key Proton signs the SRP modulus with.  This is the
#: value from Proton's own client (``SRP_MODULUS_KEY_FINGERPRINT`` in
#: proton-core's ``proton/session/api.py``).
PROTON_MODULUS_FINGERPRINT = "248097092b458509c508dac0350585c4e9518f26"

#: That key, verbatim (a copy of ``SRP_MODULUS_KEY`` from the same file).
PROTON_MODULUS_KEY = """-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEXAHLgxYJKwYBBAHaRw8BAQdAFurWXXwjTemqjD7CXjXVyKf0of7n9Ctm
L8v9enkzggHNEnByb3RvbkBzcnAubW9kdWx1c8J3BBAWCgApBQJcAcuDBgsJ
BwgDAgkQNQWFxOlRjyYEFQgKAgMWAgECGQECGwMCHgEAAPGRAP9sauJsW12U
MnTQUZpsbJb53d0Wv55mZIIiJL2XulpWPQD/V6NglBd96lZKBmInSXX/kXat
Sv+y0io+LR8i2+jV+AbOOARcAcuDEgorBgEEAZdVAQUBAQdAeJHUz1c9+KfE
kSIgcBRE3WuXC4oj5a2/U3oASExGDW4DAQgHwmEEGBYIABMFAlwBy4MJEDUF
hcTpUY8mAhsMAAD/XQD8DxNI6E78meodQI+wLsrKLeHn32iLvUqJbVDhfWSU
WO4BAMcm1u02t4VKw++ttECPt+HUgPUq5pqQWe5Q2cW4TMsE
=Y4Mw
-----END PGP PUBLIC KEY BLOCK-----"""


class PGPError(Exception):
    """The input is not a well-formed thing this module understands."""


class UnsupportedKey(PGPError):
    """The key is not the Ed25519 kind this module can verify with."""


class SignatureInvalid(PGPError):
    """The signature does not match the message, or was not made by the key."""


# -- armour ----------------------------------------------------------------

def _crc24(data: bytes) -> int:
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def dearmor(text: str, kind: str | None = None) -> bytes:
    """Decode an ASCII-armoured block; ``kind`` is e.g. ``"SIGNED MESSAGE"``."""
    if "-----BEGIN PGP " not in text:
        raise PGPError("no PGP armour block")
    lines = text.strip().splitlines()
    begin = next((i for i, line in enumerate(lines) if line.startswith("-----BEGIN PGP ")),
                 None)
    if begin is None:
        raise PGPError("no PGP armour header")
    header = lines[begin].strip("-").strip()
    if kind and kind not in header:
        raise PGPError("expected a PGP %s block, found %r" % (kind, header))
    end = next((i for i in range(begin + 1, len(lines))
                if lines[i].startswith("-----END PGP ")), None)
    if end is None:
        raise PGPError("armour block is not terminated")

    body_lines = []
    checksum = None
    for line in lines[begin + 1:end]:
        if line.startswith("="):
            checksum = line[1:].strip()
            break
        if not line.strip():
            continue
        if ":" in line and not body_lines:
            # Armour headers ("Comment:", "Version:") precede the payload.
            continue
        body_lines.append(line.strip())
    try:
        payload = base64.b64decode("".join(body_lines), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise PGPError("armour payload is not valid base64: %s" % exc) from None
    if checksum:
        try:
            expected = int.from_bytes(base64.b64decode(checksum, validate=True), "big")
        except (binascii.Error, ValueError):
            raise PGPError("armour checksum is not valid base64") from None
        if expected != _crc24(payload):
            raise PGPError("armour checksum mismatch")
    return payload


def parse_signed_message(text: str) -> tuple:
    """Split a cleartext-signed message into (body text, signature bytes)."""
    if "-----BEGIN PGP SIGNED MESSAGE-----" not in text:
        raise PGPError("not a cleartext signed message")
    head, _, rest = text.partition("-----BEGIN PGP SIGNED MESSAGE-----")
    if "-----BEGIN PGP SIGNATURE-----" not in rest:
        raise PGPError("signed message has no signature block")
    body_part, _, signature_part = rest.partition("-----BEGIN PGP SIGNATURE-----")
    lines = body_part.splitlines()
    while lines and not lines[0].strip():
        lines.pop(0)
    # Armour headers end at the first blank line; everything after is the text.
    body_start = 0
    for index, line in enumerate(lines):
        if not line.strip():
            body_start = index + 1
            break
        if ":" not in line:
            body_start = index
            break
    body_lines = lines[body_start:]
    while body_lines and not body_lines[-1].strip():
        body_lines.pop()
    body = "\n".join(body_lines)
    signature = dearmor("-----BEGIN PGP SIGNATURE-----" + signature_part,
                        "SIGNATURE")
    return body, signature


# -- packets ---------------------------------------------------------------

def packets(data: bytes) -> list:
    """Split an OpenPGP message into ``(tag, body)`` pairs."""
    result = []
    index = 0
    length = len(data)
    while index < length:
        octet = data[index]
        index += 1
        if not octet & 0x80:
            raise PGPError("bad packet header")
        if octet & 0x40:
            tag = octet & 0x3F
            size = None
            first = data[index]
            index += 1
            if first < 192:
                size = first
            elif first < 224:
                size = ((first - 192) << 8) + data[index] + 192
                index += 1
            elif first == 255:
                size = int.from_bytes(data[index:index + 4], "big")
                index += 4
            else:
                raise PGPError("partial body lengths are not supported")
        else:
            tag = (octet >> 2) & 0x0F
            length_type = octet & 0x03
            if length_type == 3:
                raise PGPError("indeterminate packet lengths are not supported")
            size = int.from_bytes(data[index:index + 2 ** length_type], "big")
            index += 2 ** length_type
        body = data[index:index + size]
        if len(body) != size:
            raise PGPError("truncated packet")
        index += size
        result.append((tag, body))
    return result


def _mpi(body: bytes, offset: int) -> tuple:
    bits = int.from_bytes(body[offset:offset + 2], "big")
    size = (bits + 7) // 8
    value = body[offset + 2:offset + 2 + size]
    if len(value) != size:
        raise PGPError("truncated MPI")
    return int.from_bytes(value, "big"), offset + 2 + size


def _ed25519_key(tag: int, body: bytes):
    """Extract (public key bytes, fingerprint) from a v4 EdDSA public key packet."""
    if tag not in (6, 14):
        raise UnsupportedKey("not a public key packet (tag %d)" % tag)
    if not body or body[0] != 4:
        raise UnsupportedKey("only v4 OpenPGP keys are supported")
    algorithm = body[5]
    if algorithm != EDDSA:
        raise UnsupportedKey("key algorithm %d is not EdDSA" % algorithm)
    offset = 6
    oid_len = body[offset]
    offset += 1
    oid = body[offset:offset + oid_len]
    offset += oid_len
    # 1.3.6.1.4.1.11591.15.1 - Ed25519
    if oid != bytes([0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01]):
        raise UnsupportedKey("EdDSA key is not on curve Ed25519")
    bits = int.from_bytes(body[offset:offset + 2], "big")
    size = (bits + 7) // 8
    raw = body[offset + 2:offset + 2 + size]
    if len(raw) != size:
        raise PGPError("truncated public key MPI")
    # Ed25519 points carry the RFC 8032 prefix octet 0x40 in OpenPGP.
    key_bytes = raw[1:] if raw[:1] == b"\x40" else raw
    if len(key_bytes) != 32:
        raise PGPError("unexpected Ed25519 public key size (%d bytes)" % len(key_bytes))
    digest = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest()
    return key_bytes, digest


def public_key(armored: str = PROTON_MODULUS_KEY) -> tuple:
    """Return (ed25519 public key bytes, fingerprint hex) for an armoured key."""
    for tag, body in packets(dearmor(armored, "PUBLIC KEY BLOCK")):
        if tag in (6, 14):
            return _ed25519_key(tag, body)
    raise PGPError("no public key packet in the armour")


def fingerprint(armored: str = PROTON_MODULUS_KEY) -> str:
    return public_key(armored)[1]


# -- signature verification ------------------------------------------------

def _signature_parts(body: bytes):
    """Split a v4 signature packet.

    ``hashed`` is the portion covered by the signature hash: the version, type,
    algorithms and the hashed subpacket field, i.e. packet bytes up to the end
    of the subpackets (RFC 4880 section 5.2.4).
    """
    if not body or body[0] != 4:
        raise UnsupportedKey("only v4 signatures are supported")
    sig_type, pk_algo, hash_algo = body[1], body[2], body[3]
    if pk_algo != EDDSA:
        raise UnsupportedKey("signature algorithm %d is not EdDSA" % pk_algo)
    hashed_len = int.from_bytes(body[4:6], "big")
    hashed = body[:6 + hashed_len]
    offset = 6 + hashed_len
    unhashed_len = int.from_bytes(body[offset:offset + 2], "big")
    offset += 2 + unhashed_len
    offset += 2  # left 16 bits of the hash
    r, offset = _mpi(body, offset)
    s, offset = _mpi(body, offset)
    return sig_type, hash_algo, hashed, r, s


def _hash_inputs(text: str) -> list:
    """Canonical cleartext candidates for hashing (RFC 4880 section 7.1).

    Line endings become CRLF, trailing whitespace is dropped and dash-escaped
    lines are unescaped.  Whether the final line ending is part of the signed
    data is ambiguous between implementations, so both readings are offered.
    """
    lines = text.split("\n")
    cleaned = []
    for line in lines:
        line = line.rstrip(" \t\r")
        if line.startswith("- "):
            line = line[2:]
        cleaned.append(line)
    body = "\r\n".join(cleaned).encode()
    return [body, body + b"\r\n"]


def verify_cleartext(text: str, armored_key: str = PROTON_MODULUS_KEY,
                     expected_fingerprint: str | None = None) -> str:
    """Verify a cleartext-signed block; return the signed text.

    Raises :class:`SignatureInvalid` if the signature does not verify, and
    :class:`UnsupportedKey` / :class:`PGPError` for anything unexpected.
    """
    key_bytes, key_fingerprint = public_key(armored_key)
    if expected_fingerprint and key_fingerprint != expected_fingerprint.lower():
        raise SignatureInvalid("the modulus key is not the pinned key "
                               "(%s != %s)" % (key_fingerprint, expected_fingerprint))

    body, signature = parse_signed_message(text)
    found = False
    for tag, packet in packets(signature):
        if tag != 2:
            continue
        _type, hash_algo, hashed, r, s = _signature_parts(packet)
        name = HASH_ALGOS.get(hash_algo)
        if name is None:
            raise UnsupportedKey("hash algorithm %d is not supported" % hash_algo)
        sig = (r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        for canonical in _hash_inputs(body):
            digest = hashlib.new(name)
            digest.update(canonical)
            digest.update(hashed)
            digest.update(b"\x04\xff")
            digest.update(len(hashed).to_bytes(4, "big"))
            if ed25519_verify(key_bytes, digest.digest(), sig):
                found = True
                break
        if found:
            break
    if not found:
        raise SignatureInvalid("the modulus signature does not verify")
    return body
