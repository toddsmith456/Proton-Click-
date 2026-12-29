"""bcrypt is the first thing Proton login depends on, so it is pinned hard."""

import ctypes
import ctypes.util
import os

import pytest

from protonvpn import bcrypt_pw as B


# Published bcrypt test vectors (OpenBSD / crypt_blowfish).
PUBLISHED = [
    (b"U*U", b"$2a$05$CCCCCCCCCCCCCCCCCCCCC.",
     b"$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"),
    (b"", b"$2a$06$DCq7YPn5Rq63x1Lad4cll.",
     b"$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s."),
]


@pytest.mark.parametrize("password,salt,expected", PUBLISHED)
def test_published_vectors_pure_python(password, salt, expected):
    assert B.hashpw_pure(password, salt) == expected


@pytest.mark.parametrize("password,salt,expected", PUBLISHED)
def test_published_vectors_via_hashpw(password, salt, expected):
    # hashpw() picks libcrypt when it can; either way the answer must match.
    assert B.hashpw(password, salt) == expected


def _libcrypt():
    name = ctypes.util.find_library("crypt")
    if not name:
        return None
    lib = ctypes.CDLL(name)
    lib.crypt.restype = ctypes.c_char_p
    lib.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    if lib.crypt(b"U*U", b"$2y$05$CCCCCCCCCCCCCCCCCCCCC.") != \
            b"$2y$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW":
        return None
    return lib


@pytest.mark.skipif(_libcrypt() is None, reason="libcrypt cannot produce $2y$ here")
def test_pure_python_matches_libcrypt_on_random_inputs():
    """The pure implementation must agree with libxcrypt on arbitrary inputs.

    This is what makes the fallback trustworthy: the reference C implementation
    is the ground truth, and it is exercised for free on any Ubuntu host.
    """
    lib = _libcrypt()
    for length in range(0, 40):
        password = os.urandom(length).replace(b"\0", b"x")
        salt = b"$2y$05$" + B.bcrypt_b64_encode(os.urandom(16))
        assert B.hashpw_pure(password, salt) == lib.crypt(password, salt)


def test_long_passwords_are_truncated_like_c():
    lib = _libcrypt()
    password = b"a" * 100
    salt = b"$2y$05$" + B.bcrypt_b64_encode(bytes(range(16)))
    expected = B.hashpw_pure(b"a" * 72, salt)
    assert B.hashpw_pure(password, salt) == expected
    if lib is not None:
        assert B.hashpw_pure(password, salt) == lib.crypt(password, salt)


def test_gensalt_shape_and_roundtrip():
    salt = B.gensalt(10)
    assert salt.startswith(b"$2y$10$")
    assert len(salt) == len(b"$2y$10$") + 22
    raw = B.bcrypt_b64_decode(salt[7:])
    assert len(raw) == 16
    assert B.bcrypt_b64_encode(raw) == salt[7:]


def test_gensalt_rejects_bad_cost():
    with pytest.raises(ValueError):
        B.gensalt(3)
    with pytest.raises(ValueError):
        B.gensalt(32)


def test_hashpw_rejects_nul_bytes():
    with pytest.raises(ValueError):
        B.hashpw(b"pass\0word", B.gensalt(4))


def test_b64_encode_matches_reference_alphabet():
    # bcrypt's alphabet starts "./A-Za-z0-9" - a plain b64 would differ here.
    assert B.bcrypt_b64_encode(b"\x00") == b".."
    assert B.bcrypt_b64_encode(b"\xff\xff\xff") == b"9999"


def test_backend_is_reported():
    assert B.active_backend_name() in ("libcrypt", "python")
