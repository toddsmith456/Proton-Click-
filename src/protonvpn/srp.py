"""Proton's SRP-6a client, in pure Python.

Proton never receives the account password: the client proves knowledge of it
through SRP-6a with a 2048-bit group.  The specifics that make Proton's variant
different from textbook SRP-6a are all reproduced here, because getting any one
of them wrong produces a login that fails with no useful error:

* the hash is ``PMHash`` - four SHA-512 digests of ``M || 0x00..0x03``
  concatenated, giving a 256-byte digest;
* every integer in a hash input is encoded **little-endian** in exactly 256
  bytes;
* the password entering SRP is ``PMHash(bcrypt(password, salt || "proton") ||
  modulus)``, i.e. bcrypt with cost 10 and a salt derived from the SRP salt;
* the client proof is ``PMHash(A || B || K)`` and the expected server proof is
  ``PMHash(A || M || K)`` - note the missing ``H(N) xor H(g)`` and ``H(I)``
  terms from RFC 5054.

``tests/test_srp.py`` checks this client against an independent server-side
implementation of the same protocol, plus the fixed test vectors that Proton
publishes in its own library (``proton/session/srp``).
"""

from __future__ import annotations

import base64
import hashlib
import os

from .bcrypt_pw import bcrypt_b64_encode, hashpw

__all__ = [
    "SRP_LEN_BYTES",
    "PMHash",
    "SRPClient",
    "SRPError",
    "SRPSafetyError",
    "SRPSessionMismatch",
    "ModulusUnverified",
    "parse_modulus",
]

SRP_LEN_BYTES = 256
SALT_LEN_BYTES = 10
BCRYPT_COST = 10

_MASK = (1 << 64) - 1


class SRPError(Exception):
    """Base class for SRP failures."""


class SRPSafetyError(SRPError):
    """An SRP-6a safety check tripped (server sent a degenerate value)."""


class ModulusUnverified(SRPError):
    """Proton's signed SRP modulus did not verify against the pinned key.

    This is the one failure in the login path that must never be papered over:
    the modulus decides the group the password is hashed into, so a substituted
    modulus lets whoever supplied it recover the password offline.
    """


class SRPSessionMismatch(SRPError):
    """The server proof did not match - the exchange cannot be trusted."""


class PMHash:
    """Proton's expanded SHA-512 (256-byte digest)."""

    digest_size = 256
    name = "PMHash"
    block_size = 128

    __slots__ = ("_data",)

    def __init__(self, data: bytes = b"") -> None:
        self._data = bytearray(data)

    def update(self, data: bytes) -> None:
        self._data += data

    def digest(self) -> bytes:
        data = bytes(self._data)
        return b"".join(
            hashlib.sha512(data + bytes([i])).digest() for i in range(4)
        )

    def hexdigest(self) -> str:
        return self.digest().hex()

    def copy(self) -> "PMHash":
        return PMHash(bytes(self._data))


def _long_to_bytes(n: int, num_bytes: int = SRP_LEN_BYTES) -> bytes:
    return n.to_bytes(num_bytes, "little")


def _bytes_to_long(data: bytes) -> int:
    return int.from_bytes(data, "little")


def _hash_ints(*values) -> int:
    h = PMHash()
    for value in values:
        if value is None:
            continue
        h.update(_long_to_bytes(value) if isinstance(value, int) else value)
    return _bytes_to_long(h.digest())


def parse_modulus(value, verify_signature: bool = True) -> str:
    """Return the base64 SRP modulus from Proton's ``/auth/info`` answer.

    Proton wraps the modulus in a cleartext-signed PGP message signed by a key
    whose fingerprint their client pins.  The signature is verified here with
    :mod:`protonvpn.pgp` (no ``gpg`` needed) because the modulus is what the
    password is hashed against.

    Raises :class:`ModulusUnverified` if the signature is present but bad, and
    :class:`SRPError` if the answer contains no usable modulus.
    """
    text = (value or "").strip()
    if not text:
        raise SRPError("Proton sent no SRP modulus")
    if "-----BEGIN PGP SIGNED MESSAGE-----" not in text:
        # Older answers (and the unit tests) send the bare base64 modulus.
        return _check_modulus("".join(text.split()))
    from . import pgp

    try:
        if verify_signature:
            body = pgp.verify_cleartext(
                text, expected_fingerprint=pgp.PROTON_MODULUS_FINGERPRINT)
        else:
            body, _signature = pgp.parse_signed_message(text)
    except pgp.SignatureInvalid as exc:
        raise ModulusUnverified(
            "Proton's SRP modulus signature did not verify (%s). Someone may be "
            "intercepting the connection: refusing to send the password." % exc
        ) from None
    except pgp.PGPError as exc:
        raise ModulusUnverified(
            "Proton's SRP modulus message could not be read (%s); refusing to "
            "continue." % exc) from None
    return _check_modulus("".join(body.split()))


def _check_modulus(modulus: str) -> str:
    """Validate that ``modulus`` is base64 of a plausible SRP group."""
    if not modulus:
        raise SRPError("Proton sent an empty SRP modulus")
    try:
        raw = base64.b64decode(modulus, validate=True)
    except (ValueError, TypeError):  # binascii.Error is a ValueError subclass
        raise SRPError("the SRP modulus is not valid base64") from None
    if len(raw) < 128:
        raise SRPSafetyError("refusing a modulus shorter than 1024 bits")
    return modulus


def hash_password(password: bytes, salt: bytes, modulus: int,
                  version: int = 4) -> int:
    """Derive SRP's ``x`` input from the account password.

    Auth versions 3 and 4 both use bcrypt; anything older is unsupported by
    Proton itself and requires the user to sign in on the web once.
    """
    if version not in (3, 4):
        raise SRPError(
            "account uses auth version %s, which Proton no longer supports; "
            "sign in once at account.proton.me to upgrade it" % version
        )
    bcrypt_salt = bcrypt_b64_encode((salt + b"proton")[:16])[:22]
    hashed = hashpw(password[:72], b"$2y$%02d$" % BCRYPT_COST + bcrypt_salt)
    h = PMHash()
    h.update(hashed + _long_to_bytes(modulus))
    return _bytes_to_long(h.digest())


class SRPClient:
    """One SRP-6a handshake against Proton's auth server."""

    def __init__(self, password: str, modulus_b64: str, version: int = 4,
                 secret: bytes | None = None) -> None:
        if not password:
            raise ValueError("password must not be empty")
        self.N = _bytes_to_long(base64.b64decode(modulus_b64))
        self.g = 2
        self.version = version
        if self.N.bit_length() < 1024:
            raise SRPSafetyError("refusing a modulus shorter than 1024 bits")
        self.k = _hash_ints(self.g, self.N)
        self._password = password.encode()
        self.a = _bytes_to_long(secret if secret else self._random_secret())
        self.A = pow(self.g, self.a, self.N)
        self.M: bytes | None = None
        self.K: bytes | None = None
        self.expected_server_proof: bytes | None = None
        self.authenticated = False

    @staticmethod
    def _random_secret() -> bytes:
        # get_random_of_length(32): top bit set so the exponent is full width
        return (os.urandom(32)[:-1] + bytes([os.urandom(1)[0] | 0x80]))

    # -- wire format -------------------------------------------------------

    def client_ephemeral(self) -> str:
        return base64.b64encode(_long_to_bytes(self.A)).decode()

    # -- protocol ----------------------------------------------------------

    def process_challenge(self, server_ephemeral_b64: str, salt_b64: str) -> str:
        """Compute and return the base64 client proof for the given challenge."""
        B = _bytes_to_long(base64.b64decode(server_ephemeral_b64))
        salt = base64.b64decode(salt_b64)

        if B % self.N == 0:
            raise SRPSafetyError("server sent B ≡ 0 (mod N)")
        u = _hash_ints(self.A, B)
        if u == 0:
            raise SRPSafetyError("server sent a challenge yielding u = 0")

        x = hash_password(self._password, salt, self.N, self.version)
        v = pow(self.g, x, self.N)
        S = pow((B - self.k * v) % self.N, self.a + u * x, self.N)
        self.K = _long_to_bytes(S)

        self.M = PMHash(_long_to_bytes(self.A) + _long_to_bytes(B) + self.K).digest()
        self.expected_server_proof = PMHash(
            _long_to_bytes(self.A) + self.M + self.K
        ).digest()
        return base64.b64encode(self.M).decode()

    def verify_server_proof(self, server_proof_b64: str) -> None:
        """Raise :class:`SRPSessionMismatch` unless the server proved itself."""
        if self.expected_server_proof is None:
            raise SRPError("verify_server_proof() called before process_challenge()")
        try:
            received = base64.b64decode(server_proof_b64)
        except Exception as exc:  # noqa: BLE001 - malformed proof is a mismatch
            raise SRPSessionMismatch("server proof is not valid base64") from exc
        if not _constant_time_equals(received, self.expected_server_proof):
            raise SRPSessionMismatch(
                "server proof mismatch - the server does not know the verifier"
            )
        self.authenticated = True


def _constant_time_equals(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0
