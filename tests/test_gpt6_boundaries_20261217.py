"""GPT-6 boundary regressions for the NaCl KDF API (2026-12-17).

The strict xfails pin a known API defect: derive() currently allows output
lengths that SecretBox cannot consume. Remove the xfail markers when the
wrapper rejects non-32-byte output lengths before running Argon2.
"""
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
@pytest.mark.xfail(
    strict=True,
    reason=(
        "NaclCryptor.derive currently accepts non-32-byte outputs; "
        "it should reject them before invoking Argon2"
    ),
)
def test_derive_rejects_key_lengths_secretbox_cannot_use(key_len):
    with pytest.raises(ValueError, match="key_len"):
        NaclCryptor.derive(
            "boundary-test-password",
            salt=SALT,
            key_len=key_len,
            **FAST_KDF,
        )
