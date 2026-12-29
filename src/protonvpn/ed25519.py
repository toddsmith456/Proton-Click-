"""Ed25519 signature verification, in plain Python.

Proton signs the SRP modulus with an Ed25519 key and pins the fingerprint.  The
official client shells out to GnuPG to check that signature; a click app has no
``gpg`` and no Python crypto library, so verification is implemented here.  It
is only ever used to check signatures (never to create them), which keeps the
surface small: no secret handling, no randomness.

Field and group arithmetic follow RFC 8032 section 5.1 (extended twisted Edwards
coordinates, ``a = -1``, ``d = -121665/121666``).
"""

from __future__ import annotations

import hashlib

__all__ = ["verify", "public_key_from_bytes"]

# Curve parameters (RFC 8032, section 5.1)
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
D2 = (2 * D) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _inv(x: int) -> int:
    return pow(x, P - 2, P)


# Points are tuples (X, Y, Z, T) in extended coordinates.
IDENTITY = (0, 1, 1, 0)


def _add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (2 * t1 * t2 * D) % P
    d = (2 * z1 * z2) % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _double(p1):
    x1, y1, z1, _t1 = p1
    a = (x1 * x1) % P
    b = (y1 * y1) % P
    c = (2 * z1 * z1) % P
    h = a + b
    e = h - ((x1 + y1) * (x1 + y1)) % P
    g = a - b
    f = c + g
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _mul(scalar: int, point) -> tuple:
    result = IDENTITY
    while scalar:
        if scalar & 1:
            result = _add(result, point)
        point = _double(point)
        scalar >>= 1
    return result


def _equal(p1, p2) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


BASE_Y = (4 * _inv(5)) % P


def _recover_x(y: int, sign: int):
    """Return x with x^2 = (y^2 - 1) / (d*y^2 + 1), or None if y is not on the curve."""
    if y >= P:
        return None
    x2 = ((y * y - 1) * _inv((D * y * y + 1) % P)) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = (x * SQRT_M1) % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


def _decode_point(data: bytes):
    if len(data) != 32:
        return None
    value = int.from_bytes(data, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    # Re-check the curve equation: y = 0 has a candidate x = 0 but is not on
    # the curve, and a point that is not on the curve must never be used.
    if (-x * x + y * y - 1 - D * x * x * y * y) % P != 0:
        return None
    return (x, y, 1, (x * y) % P)


BASE = (lambda: (lambda x: (x, BASE_Y, 1, (x * BASE_Y) % P))(
    _recover_x(BASE_Y, 0)))()
IDENTITY_ENCODED = b"\x01" + b"\x00" * 31


def public_key_from_bytes(data: bytes):
    """Alias kept for symmetry with :mod:`protonvpn.x25519`; returns a point."""
    return _decode_point(data)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Check an Ed25519 signature (RFC 8032 section 5.1.7).

    Returns ``False`` for any malformed input rather than raising: callers treat
    a bad signature the same as an error.
    """
    try:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        a_point = _decode_point(public_key)
        if a_point is None:
            return False
        r_bytes = signature[:32]
        r_point = _decode_point(r_bytes)
        if r_point is None:
            return False
        s = int.from_bytes(signature[32:], "little")
        if s >= L:
            return False
        k = int.from_bytes(
            hashlib.sha512(r_bytes + public_key + message).digest(), "little") % L
        # S*B == R + k*A
        return _equal(_mul(s, BASE), _add(r_point, _mul(k, a_point)))
    except (ValueError, ZeroDivisionError):  # pragma: no cover - defensive
        return False
