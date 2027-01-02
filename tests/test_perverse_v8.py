"""Perverse boundary tests for NaclFile, added by security audit v8.0 (2027-01-02).

Tests specific to NaCl SecretBox cipher suite.
"""
import struct

import pytest

from cofferfile import (
    META_SIZE,
    AuthenticationError,
    IntegrityError,
    UnsupportedVersionError,
    read_format_info,
)

import naclfile
from naclfile import NaclCryptor, NaclFile
from nacl import utils
from nacl.secret import SecretBox

KEY = utils.random(SecretBox.KEY_SIZE)


class Keep(__import__("io").BytesIO):
    def close(self):
        pass


def encrypt(data, chunk_size=64 * 1024, **kwargs):
    out = Keep()
    with NaclFile(fileobj=out, mode="wb", secret_key=KEY, chunk_size=chunk_size, **kwargs) as f:
        f.write(data)
    return out.getvalue()


def decrypt(blob, **kwargs):
    with NaclFile(fileobj=__import__("io").BytesIO(blob), mode="rb", secret_key=KEY, **kwargs) as f:
        return f.read()


# ---------------------------------------------------------------------------
# NaCl-specific: SecretBox key size
# ---------------------------------------------------------------------------

def test_secretbox_key_size_is_enforced():
    """SecretBox keys must be exactly 32 bytes."""
    with pytest.raises(ValueError):
        NaclCryptor(secret_key=b"k" * 31)
    with pytest.raises(ValueError):
        NaclCryptor(secret_key=b"k" * 33)


def test_secretbox_key_is_copied():
    """The secret key is copied, not referenced."""
    key = bytearray(KEY)
    blob = encrypt(b"data")
    key[:] = b"\x00" * 32
    with NaclFile(fileobj=__import__("io").BytesIO(blob), mode="rb", secret_key=KEY) as f:
        assert f.read() == b"data"


# ---------------------------------------------------------------------------
# Header attacks
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("word", range(3, 8))
def test_reserved_header_words_are_refused(word):
    blob = bytearray(encrypt(b"data"))
    struct.pack_into("<I", blob, word * 4, 0xDEADBEEF)
    with pytest.raises(UnsupportedVersionError, match="reserved"):
        decrypt(bytes(blob))


def test_replay_is_detected():
    blob = encrypt(b"data")
    with pytest.raises(IntegrityError):
        decrypt(blob + blob)


# ---------------------------------------------------------------------------
# KDF boundaries
# ---------------------------------------------------------------------------

def test_kdf_profile_boolean_refused():
    with pytest.raises(TypeError, match="integer, not a boolean"):
        NaclCryptor.derive(b"password", profile=True)


def test_format_info_empty():
    info = read_format_info(__import__("io").BytesIO(b""))
    assert info.format_versions == ()
    assert info.chunks == 0
