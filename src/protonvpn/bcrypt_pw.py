"""bcrypt password hashing for Proton's SRP-6a login.

Proton hashes the account password with bcrypt (cost 10, ``$2y$``) before it is
fed into SRP.  Ubuntu Touch's Python has no ``bcrypt`` module and no ``crypt``
module (removed in Python 3.13), so this module provides bcrypt in two ways:

* :class:`LibCryptBackend` - calls ``crypt(3)`` out of libxcrypt through
  ctypes.  This is the fast path and the one used on devices.
* :class:`PurePythonBackend` - a complete Blowfish/bcrypt implementation used
  when libxcrypt cannot produce ``$2y$`` hashes.

Both backends are pinned to the published bcrypt test vectors in
``tests/test_bcrypt.py``, and the pure-Python backend is additionally checked
against libxcrypt over random inputs there.

Only the pieces Proton needs are exposed: :func:`hashpw` with the bcrypt
"OrpheanBeholderScryDoubt" post-processing, plus base64 helpers.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os

from .blowfish_tables import BLOWFISH_P, BLOWFISH_S

__all__ = [
    "hashpw",
    "bcrypt_b64_encode",
    "bcrypt_b64_decode",
    "gensalt",
    "ProtonHashError",
    "active_backend_name",
]


class ProtonHashError(RuntimeError):
    """Raised when the password could not be hashed."""


# --------------------------------------------------------------------------
# bcrypt's variant of base64
# --------------------------------------------------------------------------

_B64_CHARS = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_B64_INDEX = {c: i for i, c in enumerate(_B64_CHARS)}


def bcrypt_b64_encode(data: bytes) -> bytes:
    """Encode ``data`` with bcrypt's non-standard base64 alphabet."""
    out = bytearray()
    off = 0
    n = len(data)
    while off < n:
        c1 = data[off]
        off += 1
        out.append(_B64_CHARS[(c1 >> 2) & 0x3F])
        c1 = (c1 & 0x03) << 4
        if off >= n:
            out.append(_B64_CHARS[c1 & 0x3F])
            break
        c2 = data[off]
        off += 1
        c1 |= (c2 >> 4) & 0x0F
        out.append(_B64_CHARS[c1 & 0x3F])
        c1 = (c2 & 0x0F) << 2
        if off >= n:
            out.append(_B64_CHARS[c1 & 0x3F])
            break
        c2 = data[off]
        off += 1
        c1 |= (c2 >> 6) & 0x03
        out.append(_B64_CHARS[c1 & 0x3F])
        out.append(_B64_CHARS[c2 & 0x3F])
    return bytes(out)


def bcrypt_b64_decode(data) -> bytes:
    """Decode bcrypt base64 (used for the 16-byte salt and for tests)."""
    if isinstance(data, str):
        data = data.encode()
    out = bytearray()
    bits = 0
    nbits = 0
    for ch in data:
        val = _B64_INDEX.get(ch)
        if val is None:
            raise ValueError("invalid bcrypt base64 character: %r" % ch)
        bits = (bits << 6) | val
        nbits += 6
        if nbits >= 8:
            nbits -= 8
            out.append((bits >> nbits) & 0xFF)
    return bytes(out)


def gensalt(cost: int = 10, rng: bytes | None = None) -> bytes:
    """Return a fresh ``$2y$<cost>$<22 base64 chars>`` salt string."""
    if not 4 <= cost <= 31:
        raise ValueError("bcrypt cost must be between 4 and 31")
    raw = rng if rng is not None else os.urandom(16)
    if len(raw) != 16:
        raise ValueError("bcrypt salt must be 16 bytes")
    return b"$2y$%02d$" % cost + bcrypt_b64_encode(raw)


# --------------------------------------------------------------------------
# Pure-Python Blowfish / bcrypt
# --------------------------------------------------------------------------

_M32 = 0xFFFFFFFF

_ORPHEAN = b"OrpheanBeholderScryDoubt"


class _Blowfish:  # pragma: no cover - exercised through bcrypt_hash
    """Minimal Blowfish with the Eksblowfish key schedule bcrypt requires."""

    __slots__ = ("P", "S")

    def __init__(self) -> None:
        self.P = list(BLOWFISH_P)
        self.S = list(BLOWFISH_S)

    def _f(self, x: int) -> int:
        S = self.S
        return (((S[(x >> 24) & 0xFF] + S[256 + ((x >> 16) & 0xFF)]) ^ S[512 + ((x >> 8) & 0xFF)])
                + S[768 + (x & 0xFF)]) & _M32

    def encipher(self, l: int, r: int) -> tuple[int, int]:
        P = self.P
        f = self._f
        for i in range(16):
            l ^= P[i]
            r ^= f(l)
            l, r = r, l
        l, r = r, l
        r ^= P[16]
        l ^= P[17]
        return l & _M32, r & _M32

    # ---- Eksblowfish (OpenBSD's Blowfish_expandstate/expand0state) --------

    @staticmethod
    def _stream2word(data: bytes, pos: int) -> tuple[int, int]:
        """Read one big-endian word from ``data``, wrapping like stream2word(3)."""
        word = 0
        n = len(data)
        for _ in range(4):
            word = (word << 8) | data[pos]
            pos += 1
            if pos >= n:
                pos = 0
        return word, pos

    def _xor_p_with(self, data: bytes) -> None:
        """P ^= words of ``data``, cycling through ``data`` as a keystream."""
        P = self.P
        pos = 0
        for i in range(18):
            word, pos = self._stream2word(data, pos)
            P[i] ^= word

    def expand0state(self, data: bytes) -> None:
        """Blowfish_expand0state: chain-encrypt zeros, ignoring ``data``."""
        self._xor_p_with(data)
        P = self.P
        l = r = 0
        for i in range(0, 18, 2):
            l, r = self.encipher(l, r)
            P[i] = l
            P[i + 1] = r
        S = self.S
        for base in range(0, 1024, 256):
            for i in range(base, base + 256, 2):
                l, r = self.encipher(l, r)
                S[i] = l
                S[i + 1] = r

    def expandstate(self, data: bytes, key: bytes) -> None:
        """Blowfish_expandstate: P ^= key, then chain-encrypt a data keystream."""
        self._xor_p_with(key)
        P = self.P
        pos = 0
        l = r = 0
        for i in range(0, 18, 2):
            w, pos = self._stream2word(data, pos)
            l ^= w
            w, pos = self._stream2word(data, pos)
            r ^= w
            l, r = self.encipher(l, r)
            P[i] = l
            P[i + 1] = r
        S = self.S
        for base in range(0, 1024, 256):
            for i in range(base, base + 256, 2):
                w, pos = self._stream2word(data, pos)
                l ^= w
                w, pos = self._stream2word(data, pos)
                r ^= w
                l, r = self.encipher(l, r)
                S[i] = l
                S[i + 1] = r

    def eks_setup(self, password: bytes, salt: bytes, cost: int) -> None:
        if not 4 <= cost <= 31:
            raise ValueError("bcrypt cost out of range")
        self.expandstate(salt, password)
        for _ in range(1 << cost):
            self.expand0state(password)
            self.expand0state(salt)


def _bcrypt_hash_pure(password: bytes, salt: bytes, cost: int) -> bytes:
    """Return the raw 23 bytes bcrypt emits after the OrpheanBeholder pass."""
    bf = _Blowfish()
    # bcrypt appends the NUL terminator that C would have added.
    key = password[:72] + b"\0"
    bf.eks_setup(key, salt, cost)

    # 3 x 64-bit blocks, 64 encryption rounds each (OpenBSD's loop shape)
    blocks = [[int.from_bytes(_ORPHEAN[i:i + 4], "big"),
               int.from_bytes(_ORPHEAN[i + 4:i + 8], "big")] for i in range(0, 24, 8)]
    for _ in range(64):
        for blk in blocks:
            blk[0], blk[1] = bf.encipher(blk[0], blk[1])
    out = b"".join(w.to_bytes(4, "big") for blk in blocks for w in blk)
    return out[:23]


def _parse_salt(salt: bytes) -> tuple[bytes, int, bytes]:
    """Split a modular-crypt bcrypt salt into (prefix, cost, raw salt)."""
    if len(salt) < 7 or salt[:1] != b"$":
        raise ValueError("invalid bcrypt salt")
    end = salt.index(b"$", 1)
    variant = salt[:end]
    if variant not in (b"$2a", b"$2b", b"$2x", b"$2y"):
        raise ValueError("unsupported bcrypt variant %r" % variant)
    try:
        cost = int(salt[end + 1:end + 3])
    except ValueError:
        raise ValueError("invalid bcrypt cost in salt")
    encoded = salt[end + 4:]
    if len(encoded) != 22:
        raise ValueError("bcrypt salt must have 22 base64 characters")
    return variant, cost, bcrypt_b64_decode(encoded)


def _finish(variant: bytes, cost: int, salt_b64: bytes, digest: bytes) -> bytes:
    return variant + b"$%02d$" % cost + salt_b64 + bcrypt_b64_encode(digest)


def hashpw_pure(password: bytes, salt: bytes) -> bytes:
    """bcrypt ``hashpw`` using the pure-Python engine."""
    if isinstance(password, str):
        password = password.encode()
    if isinstance(salt, str):
        salt = salt.encode()
    variant, cost, raw_salt = _parse_salt(salt)
    digest = _bcrypt_hash_pure(password, raw_salt, cost)
    return _finish(variant, cost, salt[salt.index(b"$", 1) + 4:], digest)


# --------------------------------------------------------------------------
# libxcrypt backend (fast path)
# --------------------------------------------------------------------------

class _LibCrypt:
    def __init__(self) -> None:
        self._lib = None
        self._usable = None

    def _load(self):
        if self._lib is not None or self._usable is False:
            return self._lib
        name = ctypes.util.find_library("crypt")
        if not name:
            self._usable = False
            return None
        try:
            lib = ctypes.CDLL(name)
            lib.crypt.restype = ctypes.c_char_p
            lib.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        except OSError:
            self._usable = False
            return None
        probe = lib.crypt(b"U*U", b"$2y$05$CCCCCCCCCCCCCCCCCCCCC.")
        if probe != b"$2y$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW":
            # Old libcrypt builds treat $2y$ as $2a$ or refuse it entirely.
            self._usable = False
            return None
        self._lib = lib
        self._usable = True
        return lib

    @property
    def available(self) -> bool:
        return self._load() is not None

    def hashpw(self, password: bytes, salt: bytes) -> bytes:
        lib = self._load()
        if lib is None:
            raise ProtonHashError("libcrypt cannot produce $2y$ hashes")
        # crypt(3) truncates at 72 bytes and needs a NUL-free C string; password
        # bytes are already NUL-free for our purposes (we reject NULs upstream).
        out = lib.crypt(password, salt)
        if not out or not out.startswith(salt[:4]):
            raise ProtonHashError("crypt(3) rejected the bcrypt salt")
        return out


_LIBCRYPT = _LibCrypt()


def active_backend_name() -> str:
    return "libcrypt" if _LIBCRYPT.available else "python"


def hashpw(password: bytes, salt: bytes) -> bytes:
    """Hash ``password`` with ``salt`` (a ``$2y$NN$...`` string)."""
    if isinstance(password, str):
        password = password.encode()
    if isinstance(salt, str):
        salt = salt.encode()
    if b"\0" in password:
        raise ValueError("password must not contain NUL bytes")
    if _LIBCRYPT.available:
        try:
            return _LIBCRYPT.hashpw(password, salt)
        except ProtonHashError:
            pass
    return hashpw_pure(password, salt)
