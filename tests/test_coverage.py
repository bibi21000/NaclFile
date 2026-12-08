# -*- encoding: utf-8 -*-
"""Tests added to cover the remaining branches and the failure paths

"""
import importlib
import io
import os
import tarfile
from random import randbytes

import pytest
from nacl import exceptions as nacl_exc, utils
from nacl.pwhash import argon2i, argon2id
from nacl.secret import SecretBox

import cofferfile
import naclfile
import naclfile.tar
import naclfile.zstd
from naclfile import NaclCryptor, NaclFile, open as nacl_open
from naclfile.tar import TarFile, open as tar_open
from naclfile.zstd import NaclFile as ZstdNaclFile, open as zstd_open

FAST = dict(ops=argon2id.OPSLIMIT_INTERACTIVE, mem=argon2id.MEMLIMIT_INTERACTIVE)
FAST_I = dict(ops=argon2i.OPSLIMIT_INTERACTIVE, mem=argon2i.MEMLIMIT_INTERACTIVE)
SALT = bytes(range(16))


def new_key():
    return utils.random(SecretBox.KEY_SIZE)


class KeepOpenBytesIO(io.BytesIO):
    """BytesIO whose content stays readable once the wrapper closed it"""

    def close(self):
        self.flush()


# --- secret_key validation --------------------------------------------------

def test_cryptor_key_none():
    with pytest.raises(ValueError, match="Invalid secret_key"):
        NaclCryptor(secret_key=None)


@pytest.mark.parametrize("bad_key", [b'', b'short', b'x' * 31, b'x' * 33, b'x' * 64])
def test_cryptor_bad_key_length(bad_key):
    with pytest.raises(ValueError):
        NaclCryptor(secret_key=bad_key)


@pytest.mark.parametrize("bad_key", ['x' * 32, 12345, ['x'] * 32, 3.14])
def test_cryptor_bad_key_type(bad_key):
    with pytest.raises((TypeError, ValueError)):
        NaclCryptor(secret_key=bad_key)


def test_cryptor_error_message_does_not_leak_key():
    with pytest.raises(Exception) as exc:
        NaclCryptor(secret_key=b'secret-key-bad')
    assert 'secret-key-bad' not in str(exc.value)


# --- encryption -------------------------------------------------------------

def test_cryptor_roundtrip_sizes():
    crypt = NaclCryptor(secret_key=new_key())
    for size in (0, 1, 16, 255, 4096, 65537):
        data = randbytes(size)
        assert crypt._decrypt(crypt._encrypt(data)) == data


def test_cryptor_chunk_layout():
    """A chunk is nonce (24) + MAC (16) + ciphertext"""
    crypt = NaclCryptor(secret_key=new_key())
    data = randbytes(100)
    chunk = crypt._encrypt(data)
    assert len(chunk) == SecretBox.NONCE_SIZE + 16 + len(data)
    assert data not in chunk


def test_cryptor_nonce_is_unique():
    crypt = NaclCryptor(secret_key=new_key())
    assert crypt._encrypt(b'same') != crypt._encrypt(b'same')


def test_cryptor_tampered_chunk():
    crypt = NaclCryptor(secret_key=new_key())
    chunk = bytearray(crypt._encrypt(randbytes(64)))
    for pos in (0, SecretBox.NONCE_SIZE + 1, len(chunk) - 1):
        bad = bytearray(chunk)
        bad[pos] ^= 0x01
        with pytest.raises(nacl_exc.CryptoError):
            crypt._decrypt(bytes(bad))


def test_cryptor_truncated_chunk():
    crypt = NaclCryptor(secret_key=new_key())
    with pytest.raises(Exception):
        crypt._decrypt(b'too short')


def test_cryptor_wrong_key():
    chunk = NaclCryptor(secret_key=new_key())._encrypt(b'data')
    with pytest.raises(nacl_exc.CryptoError):
        NaclCryptor(secret_key=new_key())._decrypt(chunk)


# --- derive -----------------------------------------------------------------

def test_derive_random_salt():
    salt1, key1 = NaclCryptor.derive('pwd', **FAST)
    salt2, key2 = NaclCryptor.derive('pwd', **FAST)
    assert len(salt1) == len(salt2) == argon2id.SALTBYTES
    assert salt1 != salt2
    assert key1 != key2


def test_derive_str_and_bytes_password_are_equivalent():
    _, k_str = NaclCryptor.derive('pwd', salt=SALT, **FAST)
    _, k_bytes = NaclCryptor.derive(b'pwd', salt=SALT, **FAST)
    assert k_str == k_bytes


def test_derive_non_ascii_password():
    _, k1 = NaclCryptor.derive('pässwörd ✓', salt=SALT, **FAST)
    _, k2 = NaclCryptor.derive('pässwörd ✓'.encode(), salt=SALT, **FAST)
    assert k1 == k2


def test_derive_password_and_salt_change_key():
    _, k1 = NaclCryptor.derive('a', salt=SALT, **FAST)
    _, k2 = NaclCryptor.derive('b', salt=SALT, **FAST)
    _, k3 = NaclCryptor.derive('a', salt=bytes(reversed(SALT)), **FAST)
    assert len({k1, k2, k3}) == 3


def test_derive_key_len():
    _, key = NaclCryptor.derive('pwd', salt=SALT, key_len=16, **FAST)
    assert len(key) == 16
    _, key = NaclCryptor.derive('pwd', salt=SALT, key_len=64, **FAST)
    assert len(key) == 64


def test_derive_key_is_usable():
    _, key = NaclCryptor.derive('pwd', salt=SALT, **FAST)
    crypt = NaclCryptor(secret_key=key)
    assert crypt._decrypt(crypt._encrypt(b'hello')) == b'hello'


def test_derive_algo_argon2id_explicit():
    _, key = NaclCryptor.derive('pwd', salt=SALT, algo='argon2id', **FAST)
    assert key == argon2id.kdf(32, b'pwd', SALT,
        opslimit=FAST['ops'], memlimit=FAST['mem'])


def test_derive_argon2i_salt_length():
    salt, _ = NaclCryptor.derive('pwd', algo='argon2i', **FAST_I)
    assert len(salt) == argon2i.SALTBYTES


@pytest.mark.parametrize("algo", ['scrypt', 'ARGON2ID', '', 'md5', 1])
def test_derive_invalid_algo(algo):
    with pytest.raises(ValueError, match="Invalid algo"):
        NaclCryptor.derive('pwd', algo=algo)


def test_derive_unknown_profile():
    from cofferfile.errors import UnsupportedVersionError
    with pytest.raises(UnsupportedVersionError):
        NaclCryptor.derive('pwd', profile=999)


def test_derive_algo_limits_when_only_algo_given(monkeypatch):
    """Only ``algo`` given and different from the profile's: the limits of the
    algorithm are used (naclfile/__init__.py line 150)"""
    calls = []

    def fake(name):
        def kdf(key_len, password, salt, opslimit, memlimit):
            calls.append((name, key_len, password, salt, opslimit, memlimit))
            return b'\x01' * key_len
        return kdf

    monkeypatch.setattr(argon2i, 'kdf', fake('argon2i'))
    monkeypatch.setattr(argon2id, 'kdf', fake('argon2id'))

    # Default profile 3 is argon2id: asking for argon2i switches to its limits
    NaclCryptor.derive('pwd', salt=SALT, algo='argon2i')
    # Profile 1 is argon2i: asking for argon2id switches to its limits
    NaclCryptor.derive('pwd', salt=SALT, algo='argon2id', profile=1)
    # Same algo as the profile: the profile's own limits stay
    NaclCryptor.derive('pwd', salt=SALT, algo='argon2id')
    # An explicit cost wins over the algorithm limits
    NaclCryptor.derive('pwd', salt=SALT, algo='argon2i', ops=2, mem=64 * 1024 * 1024)

    assert calls == [
        ('argon2i', 32, b'pwd', SALT, 8, 536870912),
        ('argon2id', 32, b'pwd', SALT, 3, 268435456),
        ('argon2id', 32, b'pwd', SALT, 8, 536870912),
        ('argon2i', 32, b'pwd', SALT, 2, 64 * 1024 * 1024),
    ]


def test_derive_profile_parameters_forwarded(monkeypatch):
    calls = []

    def kdf(key_len, password, salt, opslimit, memlimit):
        calls.append((key_len, opslimit, memlimit))
        return b'\x00' * key_len

    monkeypatch.setattr(argon2id, 'kdf', kdf)
    monkeypatch.setattr(argon2i, 'kdf', kdf)
    for profile in (1, 2, 3):
        NaclCryptor.derive('pwd', salt=SALT, profile=profile)
    assert calls == [(32, 8, 536870912), (32, 3, 268435456), (32, 8, 536870912)]


def test_kdf_profiles_are_frozen():
    """Never edit a profile: keys derived with it must stay reachable"""
    p = NaclCryptor.KDF_PROFILES
    assert p.numbers == (1, 2, 3)
    assert p.default == 3
    assert p.params(1) == {'algo': 'argon2i', 'ops': 8, 'mem': 536870912, 'key_len': 32, 'salt_len': 16}
    assert p.params(2) == {'algo': 'argon2id', 'ops': 3, 'mem': 268435456, 'key_len': 32, 'salt_len': 16}
    assert p.params(3) == {'algo': 'argon2id', 'ops': 8, 'mem': 536870912, 'key_len': 32, 'salt_len': 16}
    assert p.params() == p.params(3)


def test_algo_limits_are_read_only():
    with pytest.raises(TypeError):
        NaclCryptor._ALGO_LIMITS['argon2id'] = (1, 1)
    assert set(NaclCryptor._ALGO_LIMITS) == {'argon2id', 'argon2i'}


# --- NaclFile ---------------------------------------------------------------

def test_naclfile_bytesio_roundtrip():
    key = new_key()
    data = randbytes(5000)
    buf = KeepOpenBytesIO()
    with NaclFile(fileobj=buf, mode='wb', secret_key=key, chunk_size=1024) as ff:
        ff.write(data)
    raw = buf.getvalue()
    assert data not in raw
    with NaclFile(fileobj=io.BytesIO(raw), mode='rb', secret_key=key) as ff:
        assert ff.read() == data


def test_naclfile_empty(random_path):
    key = new_key()
    path = os.path.join(random_path, 'empty.nacl')
    with NaclFile(path, 'wb', secret_key=key):
        pass
    with NaclFile(path, 'rb', secret_key=key) as ff:
        assert ff.read() == b''


def test_naclfile_wrong_key(random_path):
    path = os.path.join(random_path, 'w.nacl')
    with NaclFile(path, 'wb', secret_key=new_key()) as ff:
        ff.write(randbytes(500))
    with pytest.raises(nacl_exc.CryptoError):
        with NaclFile(path, 'rb', secret_key=new_key()) as ff:
            ff.read()


def test_naclfile_tampered_file(random_path):
    key = new_key()
    path = os.path.join(random_path, 't.nacl')
    with NaclFile(path, 'wb', secret_key=key) as ff:
        ff.write(randbytes(2000))
    with open(path, 'rb') as f:
        raw = bytearray(f.read())
    raw[-1] ^= 0xFF
    with open(path, 'wb') as f:
        f.write(raw)
    with pytest.raises(Exception):
        with NaclFile(path, 'rb', secret_key=key) as ff:
            ff.read()


def test_naclfile_invalid_key_does_not_truncate(random_path):
    key = new_key()
    path = os.path.join(random_path, 'keep.nacl')
    with NaclFile(path, 'wb', secret_key=key) as ff:
        ff.write(b'precious')
    with pytest.raises(Exception):
        NaclFile(path, 'wb', secret_key=b'short')
    with NaclFile(path, 'rb', secret_key=key) as ff:
        assert ff.read() == b'precious'


def test_naclfile_exclusive_mode(random_path):
    key = new_key()
    path = os.path.join(random_path, 'x.nacl')
    with NaclFile(path, 'xb', secret_key=key) as ff:
        ff.write(b'once')
    with pytest.raises(FileExistsError):
        NaclFile(path, 'xb', secret_key=key)


def test_naclfile_append_mode(random_path):
    key = new_key()
    path = os.path.join(random_path, 'a.nacl')
    with NaclFile(path, 'wb', secret_key=key) as ff:
        ff.write(b'first-')
    with NaclFile(path, 'ab', secret_key=key) as ff:
        ff.write(b'second')
    with NaclFile(path, 'rb', secret_key=key) as ff:
        assert ff.read() == b'first-second'


def test_naclfile_repr_with_fileobj():
    ff = NaclFile(fileobj=io.BytesIO(), mode='wb', secret_key=new_key())
    try:
        assert repr(ff).startswith('<NaclFile ')
        assert repr(ff).endswith('>')
    finally:
        ff.close()


def test_naclfile_legacy_flag(random_path):
    key = new_key()
    path = os.path.join(random_path, 'l.nacl')
    data = randbytes(1500)
    with NaclFile(path, 'wb', secret_key=key, allow_legacy=False) as ff:
        ff.write(data)
    with NaclFile(path, 'rb', secret_key=key, allow_legacy=False) as ff:
        assert ff.read() == data
    with nacl_open(path, 'rb', secret_key=key, allow_legacy=False) as ff:
        assert ff.read() == data


def test_naclfile_partial_reads(random_path):
    key = new_key()
    path = os.path.join(random_path, 'p.nacl')
    data = randbytes(10_000)
    with NaclFile(path, 'wb', secret_key=key, chunk_size=1000) as ff:
        ff.write(data)
    with NaclFile(path, 'rb', secret_key=key) as ff:
        assert ff.read(1) == data[:1]
        assert ff.read(2500) == data[1:2501]
        assert ff.read() == data[2501:]
        assert ff.read() == b''


def test_nacl_open_text_encoding(random_path):
    key = new_key()
    path = os.path.join(random_path, 'txt.nacl')
    text = "héllo wörld — ça marche ✓\nligne 2\n"
    with nacl_open(path, 'wt', secret_key=key, encoding='utf-8') as ff:
        ff.write(text)
    with nacl_open(path, 'rt', secret_key=key, encoding='utf-8') as ff:
        assert ff.readlines() == text.splitlines(keepends=True)


def test_nacl_open_fileobj():
    key = new_key()
    buf = KeepOpenBytesIO()
    with nacl_open(buf, 'wb', secret_key=key) as ff:
        ff.write(b'in memory')
    with nacl_open(io.BytesIO(buf.getvalue()), 'rb', secret_key=key) as ff:
        assert ff.read() == b'in memory'


def test_nacl_open_with_derived_key(random_path):
    salt, key = NaclCryptor.derive('pwd', **FAST)
    path = os.path.join(random_path, 'd.nacl')
    with nacl_open(path, 'wb', secret_key=key) as ff:
        ff.write(b'derived')
    _, again = NaclCryptor.derive('pwd', salt=salt, **FAST)
    with nacl_open(path, 'rb', secret_key=again) as ff:
        assert ff.read() == b'derived'


# --- zstd -------------------------------------------------------------------

def test_zstd_compresses(random_path):
    key = new_key()
    path = os.path.join(random_path, 'c.zst')
    data = b'a' * 100_000
    with ZstdNaclFile(path, 'wb', secret_key=key) as ff:
        ff.write(data)
    assert os.path.getsize(path) < len(data) // 10
    with ZstdNaclFile(path, 'rb', secret_key=key) as ff:
        assert ff.read() == data


def test_zstd_wrong_key(random_path):
    path = os.path.join(random_path, 'wk.zst')
    with ZstdNaclFile(path, 'wb', secret_key=new_key()) as ff:
        ff.write(randbytes(2000))
    with pytest.raises(nacl_exc.CryptoError):
        with ZstdNaclFile(path, 'rb', secret_key=new_key()) as ff:
            ff.read()


def test_zstd_invalid_key():
    with pytest.raises(Exception):
        ZstdNaclFile(None, 'wb', fileobj=io.BytesIO(), secret_key=b'bad')


def test_zstd_open_text(random_path):
    key = new_key()
    path = os.path.join(random_path, 'z.txt.zst')
    with zstd_open(path, 'wt', secret_key=key, encoding='utf-8') as ff:
        ff.write("zstd ✓ texte\n")
    with zstd_open(path, 'rt', secret_key=key, encoding='utf-8') as ff:
        assert ff.read() == "zstd ✓ texte\n"


def test_zstd_repr_read_mode(random_path):
    key = new_key()
    path = os.path.join(random_path, 'r.zst')
    with ZstdNaclFile(path, 'wb', secret_key=key) as ff:
        ff.write(b'x')
    with ZstdNaclFile(path, 'rb', secret_key=key) as ff:
        assert repr(ff).startswith('<ZstdNaclFile ')


def test_zstd_close_without_nacl_file(random_path):
    """close() must not fail if nacl_file is already None (branch zstd.py 78->exit)"""
    ff = ZstdNaclFile(os.path.join(random_path, 'n.zst'), 'wb', secret_key=new_key())
    inner = ff.nacl_file
    ff.write(b'data')
    ff.nacl_file = None
    ff.close()
    inner.close()


def test_zstd_close_is_idempotent(random_path):
    ff = ZstdNaclFile(os.path.join(random_path, 'i.zst'), 'wb', secret_key=new_key())
    ff.write(b'data')
    ff.close()
    ff.close()


# --- tar --------------------------------------------------------------------

def test_tar_close_without_nacl_file(random_path):
    """close() must not fail if nacl_file is already None (branch tar.py 48->exit)"""
    ff = TarFile(os.path.join(random_path, 'n.tar'), mode='w', secret_key=new_key())
    inner = ff.nacl_file
    ff.nacl_file = None
    ff.close()
    inner.close()


def test_tar_close_is_idempotent(random_path):
    ff = TarFile(os.path.join(random_path, 'i.tar'), mode='w', secret_key=new_key())
    ff.close()
    ff.close()


def test_tar_repr_read_mode(random_path):
    key = new_key()
    path = os.path.join(random_path, 'r.tar')
    with TarFile(path, mode='w', secret_key=key):
        pass
    with TarFile(path, mode='r', secret_key=key) as ff:
        assert repr(ff).startswith('<TarZstdNacl ')


def test_tar_wrong_key(random_path):
    path = os.path.join(random_path, 'wk.tar')
    src = os.path.join(random_path, 'f.bin')
    with open(src, 'wb') as f:
        f.write(randbytes(1000))
    with TarFile(path, mode='w', secret_key=new_key()) as ff:
        ff.add(src, 'f.bin')
    with pytest.raises(Exception):
        TarFile(path, mode='r', secret_key=new_key())


def test_tar_invalid_key():
    with pytest.raises(Exception):
        TarFile(None, mode='w', fileobj=io.BytesIO(), secret_key=b'bad')


def test_tar_names_and_addfile(random_path):
    key = new_key()
    path = os.path.join(random_path, 'names.tar')
    payload = randbytes(777)
    with TarFile(path, mode='w', secret_key=key) as ff:
        info = tarfile.TarInfo('dir/inner.bin')
        info.size = len(payload)
        ff.addfile(info, io.BytesIO(payload))
    with TarFile(path, mode='r', secret_key=key) as ff:
        assert ff.getnames() == ['dir/inner.bin']
        assert ff.extractfile('dir/inner.bin').read() == payload


def test_tar_fileobj():
    key = new_key()
    buf = KeepOpenBytesIO()
    with TarFile(None, mode='w', fileobj=buf, secret_key=key) as ff:
        info = tarfile.TarInfo('a.txt')
        info.size = 3
        ff.addfile(info, io.BytesIO(b'abc'))
    with TarFile(None, mode='r', fileobj=io.BytesIO(buf.getvalue()), secret_key=key) as ff:
        assert ff.extractfile('a.txt').read() == b'abc'


def test_tar_options_forwarded(random_path):
    """level_or_option, zstd_dict, chunk_size, format_version and allow_legacy are
    consumed by the constructor"""
    from naclfile.zstd import CParameter
    key = new_key()
    path = os.path.join(random_path, 'opt.tar')
    src = os.path.join(random_path, 'f.bin')
    data = randbytes(3000)
    with open(src, 'wb') as f:
        f.write(data)
    with TarFile(path, mode='w', secret_key=key, chunk_size=512,
            level_or_option={CParameter.compressionLevel: 5}, allow_legacy=False) as ff:
        ff.add(src, 'f.bin')
    with TarFile(path, mode='r', secret_key=key, allow_legacy=False) as ff:
        assert ff.extractfile('f.bin').read() == data


def test_tar_extraction_filter_is_safe_by_default():
    assert TarFile.extraction_filter is cofferfile.SAFE_EXTRACTION_FILTER


def test_tar_blocks_path_traversal_by_default(random_path):
    key = new_key()
    path = os.path.join(random_path, 'evil.tar')
    with TarFile(path, mode='w', secret_key=key) as ff:
        info = tarfile.TarInfo('../escaped.txt')
        info.size = 4
        ff.addfile(info, io.BytesIO(b'evil'))
    dest = os.path.join(random_path, 'dest')
    os.makedirs(dest)
    with TarFile(path, mode='r', secret_key=key) as ff:
        with pytest.raises(tarfile.FilterError):
            ff.extractall(dest)
    assert not os.path.exists(os.path.join(random_path, 'escaped.txt'))


def test_tar_without_safe_filter(monkeypatch):
    """No safe filter in cofferfile (old Python): no override is installed
    (branch tar.py 20->23)"""
    monkeypatch.setattr(cofferfile, 'SAFE_EXTRACTION_FILTER', None)
    try:
        reloaded = importlib.reload(naclfile.tar)
        assert 'extraction_filter' not in vars(reloaded.TarFile)
    finally:
        monkeypatch.undo()
        importlib.reload(naclfile.tar)
    assert 'extraction_filter' in vars(naclfile.tar.TarFile)


def test_tar_open_text_args_rejected(random_path):
    with pytest.raises(ValueError):
        tar_open(os.path.join(random_path, 'e.tar'), 'wb', secret_key=new_key(), encoding='utf-8')
