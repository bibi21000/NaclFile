"""Lazy module loaders of :class:`naclfile.NaclCryptor`."""
import importlib

import pytest

from naclfile import NaclCryptor

LOADERS = {
    "_imp_hmac": "hmac",
    "_imp_nacl_secret": "nacl.secret",
    "_imp_nacl_exceptions": "nacl.exceptions",
    "_imp_nacl_utils": "nacl.utils",
    "_imp_nacl_pwhash_argon2i": "nacl.pwhash.argon2i",
    "_imp_nacl_pwhash_argon2id": "nacl.pwhash.argon2id",
}


@pytest.mark.parametrize("attr, module", sorted(LOADERS.items()))
def test_lazy_loader_returns_the_module(attr, module):
    assert getattr(NaclCryptor, attr) is importlib.import_module(module)


def test_nacl_utils_random_is_usable():
    utils = NaclCryptor._imp_nacl_utils
    assert len(utils.random(32)) == 32
