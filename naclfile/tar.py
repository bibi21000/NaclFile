"""Tar archives in a zstd compressed NaCl file.

The layer is :class:`cofferfile.tar.TarCofferFile`: safe extraction, and ``'a'`` mode
which rewrites the archive.
"""
from cofferfile.tar import TarCofferFile, open_tar

from . import APPEND, CHUNK_SIZE, EXCLUSIVE, MAX_CHUNK_SIZE, READ, WRITE  # noqa F401
from .zstd import NaclFile as ZstdNaclFile


class TarFile(TarCofferFile):
    zstd_class = ZstdNaclFile
    _encrypted_attr = 'nacl_file'

    def __init__(self, name=None, mode='r', fileobj=None, secret_key=None, **kwargs):
        super().__init__(name, mode, fileobj=fileobj, secret_key=secret_key, **kwargs)

    def __repr__(self):
        s = repr(self.nacl_file)
        return '<TarZstdNacl ' + s[1:-1] + ' ' + hex(id(self)) + '>'


def open(filename, mode="rb", secret_key=None, **kwargs):
    """Open a zstd NaCl tar archive (modes ``r``, ``w``, ``x``, ``a``)."""
    return open_tar(TarFile, filename, mode=mode, secret_key=secret_key, **kwargs)
