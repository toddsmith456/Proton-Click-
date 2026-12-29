"""X25519 (Curve25519 Diffie-Hellman) in pure Python.

WireGuard peers are identified by X25519 key pairs, so the client has to be
able to generate one and derive its public half.  Ubuntu Touch's Python has no
``cryptography`` module, and pulling a compiled extension into a click is not an
option, so this is a direct transcription of the reference implementation in
RFC 7748 (section 5) on Python integers.

Speed is irrelevant here: key generation happens once per tunnel, and the
scalar multiplication costs well under 10 ms.

``tests/test_x25519.py`` pins this to the RFC 7748 test vectors (including the
iterated 1000x test) and to the "Diffie-Hellman must agree" property.
"""

from __future__ import annotations

import base64
import os

__all__ = [
    "x25519",
    "x25519_base",
    "generate_private_key",
    "public_from_private",
    "keypair",
    "WG_KEY_LENGTH",
]

WG_KEY_LENGTH = 32
_P = 2 ** 255 - 19
_A24 = 121665
_MASK = (1 << 255) - 1


def _clamp(k: bytes) -> int:
    if len(k) != WG_KEY_LENGTH:
        raise ValueError("X25519 scalars must be 32 bytes")
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(bytes(b), "little")


def x25519(k: bytes, u: bytes) -> bytes:
    """Compute the X25519 shared secret for scalar ``k`` and point ``u``."""
    scalar = _clamp(k)
    x1 = int.from_bytes(u, "little") & _MASK

    x2, z2 = 1, 0
    x3, z3 = x1, 1
    swap = 0
    for t in reversed(range(255)):
        k_t = (scalar >> t) & 1
        swap ^= k_t
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = k_t

        a = (x2 + z2) % _P
        aa = (a * a) % _P
        b = (x2 - z2) % _P
        bb = (b * b) % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = (d * a) % _P
        cb = (c * b) % _P
        x3 = pow((da + cb) % _P, 2, _P)
        z3 = (x1 * pow((da - cb) % _P, 2, _P)) % _P
        x2 = (aa * bb) % _P
        z2 = (e * ((aa + _A24 * e) % _P)) % _P

    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2

    result = (x2 * pow(z2, _P - 2, _P)) % _P
    return result.to_bytes(WG_KEY_LENGTH, "little")


def x25519_base(k: bytes) -> bytes:
    """Derive a public key from a private key (base point u = 9)."""
    return x25519(k, (9).to_bytes(WG_KEY_LENGTH, "little"))


def generate_private_key() -> bytes:
    """Return a fresh, clamped WireGuard private key."""
    raw = bytearray(os.urandom(WG_KEY_LENGTH))
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    return bytes(raw)


def public_from_private(private_key: bytes) -> bytes:
    return x25519_base(private_key)


def keypair() -> tuple[str, str]:
    """Return ``(private_b64, public_b64)`` for a new WireGuard key pair."""
    private = generate_private_key()
    public = x25519_base(private)
    return (
        base64.b64encode(private).decode(),
        base64.b64encode(public).decode(),
    )
