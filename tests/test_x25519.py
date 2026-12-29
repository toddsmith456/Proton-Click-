"""X25519 against the RFC 7748 test vectors."""

import base64

import pytest

from protonvpn import x25519


def h(value: str) -> bytes:
    return bytes.fromhex(value)


SCALAR_A = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
SCALAR_B = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")


def test_rfc7748_public_keys():
    assert x25519.x25519_base(SCALAR_A).hex() == \
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    assert x25519.x25519_base(SCALAR_B).hex() == \
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"


def test_rfc7748_shared_secret():
    shared = x25519.x25519(SCALAR_A, x25519.x25519_base(SCALAR_B))
    assert shared.hex() == \
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    # and symmetrically
    assert shared == x25519.x25519(SCALAR_B, x25519.x25519_base(SCALAR_A))


def test_rfc7748_iterated_1000_times():
    k = u = h("0900000000000000000000000000000000000000000000000000000000000000")
    for _ in range(1000):
        k, u = x25519.x25519(k, u), k
    assert k.hex() == \
        "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"


def test_keypair_is_valid_and_clamped():
    private_b64, public_b64 = x25519.keypair()
    private = base64.b64decode(private_b64)
    public = base64.b64decode(public_b64)
    assert len(private) == 32 and len(public) == 32
    assert private[0] & 7 == 0                 # low three bits cleared
    assert private[31] & 128 == 0              # top bit cleared
    assert private[31] & 64 == 64              # second-highest bit set
    assert x25519.public_from_private(private) == public


def test_keypairs_differ():
    assert x25519.keypair() != x25519.keypair()


def test_rejects_wrong_scalar_length():
    with pytest.raises(ValueError):
        x25519.x25519(b"short", bytes(32))


def test_diffie_hellman_agrees_for_random_pairs():
    for _ in range(5):
        a_priv, a_pub = x25519.keypair()
        b_priv, b_pub = x25519.keypair()
        left = x25519.x25519(base64.b64decode(a_priv), base64.b64decode(b_pub))
        right = x25519.x25519(base64.b64decode(b_priv), base64.b64decode(a_pub))
        assert left == right
