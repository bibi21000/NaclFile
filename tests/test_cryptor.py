# -*- encoding: utf-8 -*-
"""Test module

"""
import os
import io

from nacl import utils
from nacl.secret import SecretBox
from nacl.pwhash import argon2i, argon2id

from naclfile import NaclCryptor as Cryptor

import pytest

# The default of Cryptor.derive is argon2id, 8 passes, 512 MiB per call. Run in parallel (xdist)
# it can exhaust the memory of a CI runner. Only test_cryptor_class and
# test_cryptor_defaults keep the defaults (to cover them), the others use light parameters.
FAST = dict(ops=argon2id.OPSLIMIT_INTERACTIVE, mem=argon2id.MEMLIMIT_INTERACTIVE, allow_weak=True)
FAST_I = dict(ops=argon2i.OPSLIMIT_INTERACTIVE, mem=argon2i.MEMLIMIT_INTERACTIVE, allow_weak=True)
SALT = bytes(range(16))


def test_cryptor(random_path, random_name):
    key = utils.random(SecretBox.KEY_SIZE)
    cryptor = Cryptor(secret_key=key)
    derive = cryptor.derive('test', **FAST)

@pytest.mark.xdist_group('heavy-kdf')
def test_cryptor_class(random_path, random_name):
    derive = Cryptor.derive('test')
    with pytest.raises(TypeError):
        derive = Cryptor.derive(None)

def test_cryptor_bad(random_path, random_name):
    key = utils.random(SecretBox.KEY_SIZE)
    cryptor = Cryptor(secret_key=key)

    with pytest.raises(TypeError):
        derive = cryptor.derive(None)

def test_cryptor_derive(random_path, random_name):
    import secrets
    salt, derive1 = Cryptor.derive('test', **FAST)
    _, derive2 = Cryptor.derive('test', salt=salt, **FAST)
    crypt1 = Cryptor(secret_key=derive1)
    crypt2 = Cryptor(secret_key=derive2)
    text = secrets.token_bytes(1785)
    crypted = crypt1._encrypt(text)
    uncrypted = crypt1._decrypt(crypted)
    assert uncrypted == text
    uncrypted = crypt2._decrypt(crypted)
    assert uncrypted == text

def test_cryptor_derive_2(random_path, random_name):
    import secrets
    password = secrets.token_bytes(43)
    salt, derive1 = Cryptor.derive(password, **FAST)
    _, derive2 = Cryptor.derive(password, salt=salt, **FAST)
    crypt1 = Cryptor(secret_key=derive1)
    crypt2 = Cryptor(secret_key=derive2)
    text = secrets.token_bytes(27)
    crypted = crypt1._encrypt(text)
    uncrypted = crypt1._decrypt(crypted)
    assert uncrypted == text
    uncrypted = crypt2._decrypt(crypted)
    assert uncrypted == text

@pytest.mark.xdist_group('heavy-kdf')
def test_cryptor_defaults():
    """The defaults are argon2id with 8 passes and 512 MiB (profile 3)"""
    salt, key = Cryptor.derive('test', salt=SALT)
    assert salt == SALT
    assert len(key) == SecretBox.KEY_SIZE
    assert key == argon2id.kdf(SecretBox.KEY_SIZE, b'test', SALT,
        opslimit=8, memlimit=512 * 1024 * 1024)

@pytest.mark.xdist_group('heavy-kdf')
def test_cryptor_profile_2_is_the_previous_default():
    """profile=2 derives again the keys of the previous release (argon2id MODERATE)"""
    _, key = Cryptor.derive('test', salt=SALT, profile=2)
    assert key == argon2id.kdf(SecretBox.KEY_SIZE, b'test', SALT,
        opslimit=argon2id.OPSLIMIT_MODERATE, memlimit=argon2id.MEMLIMIT_MODERATE)
    _, default = Cryptor.derive('test', salt=SALT)
    assert key != default

def test_cryptor_argon2id():
    salt, key = Cryptor.derive('test', salt=SALT, **FAST)
    assert key == argon2id.kdf(SecretBox.KEY_SIZE, b'test', SALT,
        opslimit=argon2id.OPSLIMIT_INTERACTIVE, memlimit=argon2id.MEMLIMIT_INTERACTIVE)
    assert len(Cryptor.derive('test', **FAST)[0]) == argon2id.SALTBYTES

def test_cryptor_argon2i_compat():
    """Keys derived by the previous versions (argon2i) must still be reachable"""
    _, key = Cryptor.derive('test', salt=SALT, algo='argon2i', **FAST_I)
    # Reference computed with the argon2i implementation of the previous versions
    assert key.hex() == '63dfd377a6177ca8b9e7591416d8ac8394462f4ea17bf72f16154ff37ade5d58'
    _, key_id = Cryptor.derive('test', salt=SALT, **FAST_I)
    assert key_id != key

def test_cryptor_bad_algo():
    with pytest.raises(ValueError):
        Cryptor.derive('test', algo='scrypt')
