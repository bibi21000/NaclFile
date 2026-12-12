"""Boundary tests added by the security audit of 2026-12 (see AUDITS.md in
CofferFile). Tests marked *characterization* document the current behaviour
of a point flagged by the audit: update them if the behaviour is hardened.
"""
import os

import pytest
from cofferfile import AuthenticationError, UnsupportedVersionError
from nacl.exceptions import CryptoError
from nacl.pwhash import argon2id

from naclfile import NaclCryptor, NaclFile

KEY = os.urandom(32)
FAST = {"ops": argon2id.OPSLIMIT_INTERACTIVE, "mem": argon2id.MEMLIMIT_INTERACTIVE}


def write_file(path, data=b"0123456789abcdef", secret_key=None, **kwargs):
    with NaclFile(path, "wb", secret_key=secret_key or KEY, **kwargs) as f:
        f.write(data)


# ------------------------------------------------------------------ the key

@pytest.mark.parametrize("length", [0, 1, 31, 33, 64])
def test_key_length_boundaries_are_refused(length):
    with pytest.raises(ValueError, match="exactly 32"):
        NaclCryptor(secret_key=os.urandom(length))


@pytest.mark.parametrize("bad", ["0" * 32, 12345, None])
def test_key_must_be_bytes_like(bad):
    with pytest.raises((ValueError, TypeError)):
        NaclCryptor(secret_key=bad)


def test_error_message_does_not_echo_the_key():
    key = os.urandom(31)
    with pytest.raises(ValueError) as excinfo:
        NaclCryptor(secret_key=key)
    assert key not in excinfo.value.args[0].encode()


def test_bad_key_does_not_truncate_the_existing_file(tmp_path):
    path = tmp_path / "x.enc"
    write_file(path)
    before = path.read_bytes()
    with pytest.raises(ValueError, match="exactly 32"):
        NaclFile(path, "wb", secret_key=b"short")
    assert path.read_bytes() == before


# ----------------------------------------------------------------- privacy

def test_each_chunk_gets_a_fresh_nonce():
    """SecretBox picks a random nonce per encryption: the same plaintext
    never produces the same ciphertext."""
    cryptor = NaclCryptor(secret_key=KEY)
    assert cryptor._encrypt(b"same") != cryptor._encrypt(b"same")


def test_two_files_of_the_same_data_differ(tmp_path):
    first, second = tmp_path / "a.enc", tmp_path / "b.enc"
    write_file(first, b"identical")
    write_file(second, b"identical")
    assert first.read_bytes() != second.read_bytes()


# ------------------------------------------------------------ authentication

def _tamper(path, offset):
    blob = bytearray(path.read_bytes())
    blob[offset] ^= 0x01
    path.write_bytes(bytes(blob))


def test_tampered_payload_fails_authentication(tmp_path):
    path = tmp_path / "x.enc"
    write_file(path, b"A" * 100)
    _tamper(path, 40)  # inside the first encrypted payload
    with pytest.raises(AuthenticationError), NaclFile(path, "rb", secret_key=KEY) as f:
        f.read()


def test_tampered_header_fails_authentication(tmp_path):
    """Since suite 1 a copy of the chunk header is authenticated inside the
    SecretBox box: flipping the format version word fails the comparison."""
    path = tmp_path / "x.enc"
    write_file(path, b"A" * 100)
    _tamper(path, 4)  # format version word of the first chunk header
    with pytest.raises(AuthenticationError), NaclFile(path, "rb", secret_key=KEY) as f:
        f.read()


def test_wrong_key_fails_authentication(tmp_path):
    path = tmp_path / "x.enc"
    write_file(path, b"A" * 100)
    with pytest.raises(AuthenticationError), NaclFile(path, "rb", secret_key=os.urandom(32)) as f:
        f.read()


def test_authentication_error_is_also_a_crypto_error(tmp_path):
    """Existing ``except CryptoError`` clauses keep working."""
    path = tmp_path / "x.enc"
    write_file(path, b"A" * 100)
    _tamper(path, 40)
    with pytest.raises(CryptoError), NaclFile(path, "rb", secret_key=KEY) as f:
        f.read()


# ------------------------------------------------------------- derivation

def test_derive_rejects_invalid_costs():
    with pytest.raises(ValueError):
        NaclCryptor.derive("pw", salt=b"0" * 16, ops=0, mem=8192)
    with pytest.raises(ValueError):
        NaclCryptor.derive("pw", salt=b"0" * 16, ops=1, mem=8191)
    with pytest.raises(ValueError):
        NaclCryptor.derive("pw", algo="argon2d")


def test_derive_unknown_profile_is_refused():
    with pytest.raises(UnsupportedVersionError):
        NaclCryptor.derive("pw", profile=99)


def test_derive_rejects_an_empty_password():
    with pytest.raises(ValueError):
        NaclCryptor.derive("", salt=b"0" * 16, **FAST)


def test_derive_key_len_override_still_makes_a_valid_key():
    _, key = NaclCryptor.derive("pw", salt=b"0" * 16, key_len=32, **FAST)
    cryptor = NaclCryptor(secret_key=key)
    assert cryptor._decrypt(cryptor._encrypt(b"data")) == b"data"


def test_derive_accepts_salts_below_the_profile_length_characterization():
    """Audit finding F-1 (argon2 variant): libsodium refuses an empty salt
    (it requires SALTBYTES=16) but the caller can pass any 16+ bytes salt;
    the 16 bytes minimum happens to match the profile salt_len here."""
    with pytest.raises(ValueError):
        NaclCryptor.derive("pw", salt=b"", **FAST)
    tiny = NaclCryptor.derive("pw", salt=b"x" * 16, **FAST)
    full = NaclCryptor.derive("pw", salt=b"0" * 16, **FAST)
    assert tiny[1] != full[1]


def test_default_kdf_profile_is_pinned():
    """N-1 characterization: the default profile is argon2id with 8 passes
    and 512 MiB of memory. Pin it so the default cost can not change
    silently (update this test and the docs if the default is ever moved)."""
    assert NaclCryptor.KDF_PROFILES.default == 3
    params = NaclCryptor.KDF_PROFILES.params()
    assert params["algo"] == "argon2id"
    assert params["ops"] == 8
    assert params["mem"] == 512 * 1024 * 1024


def test_argon2i_profile_is_legacy_only():
    """N-2 characterization: argon2i (profile 1) is reachable only by an
    explicit ``profile=1`` request, never by default."""
    assert NaclCryptor.KDF_PROFILES.params(1)["algo"] == "argon2i"
    assert [
        n for n in NaclCryptor.KDF_PROFILES.numbers if n != 1
        and NaclCryptor.KDF_PROFILES.params(n)["algo"] == "argon2i"
    ] == []
