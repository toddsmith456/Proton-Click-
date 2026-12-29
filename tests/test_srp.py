"""SRP-6a: checked against a second, independently written implementation.

The server side below is written from the protocol definition (and Proton's
published deviations from RFC 5054) using ``hashlib`` directly, not the module
under test.  The two implementations have to agree on ``k``, ``u``, ``S``, the
client proof ``M`` and the server proof before a login can succeed, so any slip
in endianness, byte width or argument order shows up as a failing test rather
than as an "invalid credentials" on a real device.
"""

import base64
import hashlib
import os

import pytest

from protonvpn import srp
from protonvpn.bcrypt_pw import bcrypt_b64_encode, hashpw

# One of the moduli Proton publishes in its own client's test fixtures.
MODULUS_HEX = (
    "1B64DF29DEDD8656245DB7EEE751442AD9CF1DAFC5A71A94076385C2FBF9FA7AD63E94CB365EC94E"
    "BA5BE131CF63D3930CAC4755DE6D0625C24DD9A906551D216601222EBA94FF50C78B8B26DBF27636"
    "F4019F1700BA091287462CFFAD4F88B22D66BBF8993090865E46D077EC1FDB78CB2AB0D036AD786B"
    "046B5D93BD473C95779914CB93F607FD7EFB9D34161951263CE794BF181FB301EE444D170999EAFF"
    "9427CC4151BD91A755F1A184009C1418B16EEC7BFC2D5F88D42B38A4CC176B73EAB132FE37DD7E1"
    "162DCA1D13E81A6F10F090DE77EB8CC492CD0B19BB6FC151F5B4AD56B14308D582D86471390C4223"
    "400AEE3D5E94C973FB997D59F8A9F309F"
)


# --------------------------------------------------------------------------
# independent implementation (test-side reference)
# --------------------------------------------------------------------------

def ref_pmhash(*chunks) -> bytes:
    data = b"".join(chunks)
    return b"".join(hashlib.sha512(data + bytes([i])).digest() for i in range(4))


def ref_le(value: int, width: int = 256) -> bytes:
    return value.to_bytes(width, "little")


def ref_hash_ints(*values) -> int:
    parts = []
    for value in values:
        parts.append(ref_le(value) if isinstance(value, int) else value)
    return int.from_bytes(ref_pmhash(*parts), "little")


def ref_hash_password(password: bytes, salt: bytes, modulus: int) -> int:
    bcrypt_salt = bcrypt_b64_encode((salt + b"proton")[:16])[:22]
    hashed = hashpw(password[:72], b"$2y$10$" + bcrypt_salt)
    return int.from_bytes(ref_pmhash(hashed, ref_le(modulus)), "little")


class FakeServer:
    """The server half of the exchange, written independently of the client."""

    def __init__(self, password: str, modulus_bytes: bytes, salt: bytes,
                 secret: bytes) -> None:
        self.N = int.from_bytes(modulus_bytes, "little")
        self.g = 2
        self.salt = salt
        self.v = pow(self.g, ref_hash_password(password.encode(), salt, self.N), self.N)
        self.k = ref_hash_ints(self.g, self.N)
        self.b = int.from_bytes(secret, "little")
        self.B = (self.k * self.v + pow(self.g, self.b, self.N)) % self.N

    def server_ephemeral_b64(self) -> str:
        return base64.b64encode(ref_le(self.B)).decode()

    def salt_b64(self) -> str:
        return base64.b64encode(self.salt).decode()

    def check_proof(self, client_ephemeral_b64: str, client_proof_b64: str):
        A = int.from_bytes(base64.b64decode(client_ephemeral_b64), "little")
        M = base64.b64decode(client_proof_b64)
        u = ref_hash_ints(A, self.B)
        S = pow(A * pow(self.v, u, self.N), self.b, self.N)
        K = ref_le(S)
        expected_M = ref_pmhash(ref_le(A), ref_le(self.B), K)
        server_proof = ref_pmhash(ref_le(A), expected_M, K)
        return M == expected_M, base64.b64encode(server_proof).decode()


def make_server(password="correct horse battery staple", seed=1):
    modulus = bytes.fromhex(MODULUS_HEX)
    return FakeServer(password, modulus, bytes(range(seed, seed + 16)),
                      bytes(range(seed + 32, seed + 64)))


# --------------------------------------------------------------------------
# tests
# --------------------------------------------------------------------------

def test_pmhash_is_four_sha512_rounds():
    assert srp.PMHash(b"hello").digest() == ref_pmhash(b"hello")
    assert len(srp.PMHash(b"hello").digest()) == 256


def test_pmhash_hexdigest_and_copy():
    h = srp.PMHash(b"abc")
    h2 = h.copy()
    h2.update(b"def")
    assert h.hexdigest() == ref_pmhash(b"abc").hex()
    assert h2.hexdigest() == ref_pmhash(b"abcdef").hex()


def test_hash_password_matches_independent_derivation():
    modulus = bytes.fromhex(MODULUS_HEX)
    salt = bytes(range(16))
    password = "pässwörd with spaces".encode()
    expected = ref_hash_password(password, salt, int.from_bytes(modulus, "little"))
    got = srp.hash_password(password, salt, int.from_bytes(modulus, "little"), 4)
    assert got == expected


def test_unsupported_auth_version_is_rejected():
    with pytest.raises(srp.SRPError):
        srp.hash_password(b"pw", b"saltsaltsa", 12345, version=1)


def test_full_handshake_agrees_with_reference_server():
    server = make_server()
    client = srp.SRPClient("correct horse battery staple",
                           base64.b64encode(bytes.fromhex(MODULUS_HEX)).decode())
    ephemeral = client.client_ephemeral()
    proof = client.process_challenge(server.server_ephemeral_b64(), server.salt_b64())

    ok, server_proof = server.check_proof(ephemeral, proof)
    assert ok, "client proof did not match the reference server"
    client.verify_server_proof(server_proof)
    assert client.authenticated
    # K must agree too: it is what both sides derive for the session key.
    assert client.K == ref_le(pow(
        int.from_bytes(base64.b64decode(ephemeral), "little") *
        pow(server.v, ref_hash_ints(
            int.from_bytes(base64.b64decode(ephemeral), "little"), server.B),
            server.N),
        server.b, server.N))


@pytest.mark.parametrize("password", ["a", "hunter2", "x" * 71, "y" * 72,
                                      "z" * 73, "ünïcødé 🔐"])
def test_handshake_for_password_lengths(password):
    server = make_server(password=password, seed=7)
    client = srp.SRPClient(password,
                           base64.b64encode(bytes.fromhex(MODULUS_HEX)).decode())
    proof = client.process_challenge(server.server_ephemeral_b64(), server.salt_b64())
    ok, server_proof = server.check_proof(client.client_ephemeral(), proof)
    assert ok
    client.verify_server_proof(server_proof)
    assert client.authenticated


def test_wrong_password_fails_the_proof():
    server = make_server(password="right password")
    client = srp.SRPClient("wrong password",
                           base64.b64encode(bytes.fromhex(MODULUS_HEX)).decode())
    proof = client.process_challenge(server.server_ephemeral_b64(), server.salt_b64())
    ok, _ = server.check_proof(client.client_ephemeral(), proof)
    assert not ok


def test_server_proof_mismatch_is_detected():
    server = make_server()
    client = srp.SRPClient("correct horse battery staple",
                           base64.b64encode(bytes.fromhex(MODULUS_HEX)).decode())
    proof = client.process_challenge(server.server_ephemeral_b64(), server.salt_b64())
    _, server_proof = server.check_proof(client.client_ephemeral(), proof)
    tampered = base64.b64encode(b"\x00" * 256).decode()
    with pytest.raises(srp.SRPSessionMismatch):
        client.verify_server_proof(tampered)
    assert not client.authenticated
    client.verify_server_proof(server_proof)  # the honest proof still passes
    assert client.authenticated


def test_degenerate_server_ephemeral_is_refused():
    client = srp.SRPClient("pw", base64.b64encode(bytes.fromhex(MODULUS_HEX)).decode())
    with pytest.raises(srp.SRPSafetyError):
        client.process_challenge(base64.b64encode(srp._long_to_bytes(0)).decode(),
                                 base64.b64encode(bytes(range(16))).decode())


def test_short_modulus_is_refused():
    weak = base64.b64encode(os.urandom(64)).decode()
    with pytest.raises(srp.SRPSafetyError):
        srp.SRPClient("pw", weak)


def test_empty_password_is_refused():
    with pytest.raises(ValueError):
        srp.SRPClient("", base64.b64encode(bytes.fromhex(MODULUS_HEX)).decode())


def test_fixed_secret_is_deterministic():
    modulus = base64.b64encode(bytes.fromhex(MODULUS_HEX)).decode()
    a = srp.SRPClient("pw", modulus, secret=bytes(range(32)))
    b = srp.SRPClient("pw", modulus, secret=bytes(range(32)))
    assert a.client_ephemeral() == b.client_ephemeral()
