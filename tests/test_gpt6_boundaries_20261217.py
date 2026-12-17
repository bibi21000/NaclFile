"""Regression tests for the NaCl KDF API boundaries."""

import pytest
from nacl.secret import SecretBox

from naclfile import NaclCryptor


FAST_KDF = {
    "ops": 1,
    "mem": 8192,
    "allow_weak": True,
}
SALT = b"0123456789abcdef"


def test_derive_returns_a_secretbox_compatible_key_at_exact_length():
    salt, key = NaclCryptor.derive(
        "boundary-test-password",
        salt=SALT,
        key_len=SecretBox.KEY_SIZE,
        **FAST_KDF,
    )

    assert salt == SALT
    assert len(key) == SecretBox.KEY_SIZE
    SecretBox(key)


@pytest.mark.parametrize("key_len", [31, 33])
def test_derive_rejects_key_lengths_secretbox_cannot_use(key_len):
    with pytest.raises(ValueError, match="key_len"):
        NaclCryptor.derive(
            "boundary-test-password",
            salt=SALT,
            key_len=key_len,
            **FAST_KDF,
        )


@pytest.mark.parametrize(
    "salt",
    [bytearray(SALT), memoryview(SALT)],
    ids=["bytearray", "memoryview"],
)
def test_derive_accepts_bytes_like_salts_and_returns_immutable_bytes(salt):
    returned_salt, key = NaclCryptor.derive(
        "boundary-test-password",
        salt=salt,
        **FAST_KDF,
    )

    assert returned_salt == SALT
    assert isinstance(returned_salt, bytes)
    assert len(key) == SecretBox.KEY_SIZE


def test_derive_rejects_text_salt():
    with pytest.raises(TypeError, match="salt must be bytes"):
        NaclCryptor.derive(
            "boundary-test-password",
            salt="0123456789abcdef",
            **FAST_KDF,
        )


@pytest.mark.parametrize("salt", [b"short", b"0123456789abcdefg"])
def test_derive_rejects_salts_not_exactly_sixteen_bytes(salt):
    with pytest.raises(ValueError, match="salt length"):
        NaclCryptor.derive(
            "boundary-test-password",
            salt=salt,
            **FAST_KDF,
        )
