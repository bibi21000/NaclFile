"""Zstd compressed NaCl files (multithreaded zstd compressor).

The layer is :class:`cofferfile.zstd.ZstdCofferFile`.
"""
from pyzstd import CParameter, DParameter  # noqa F401

from cofferfile.zstd import ZstdCofferFile, open_zstd

from . import APPEND, CHUNK_SIZE, EXCLUSIVE, MAX_CHUNK_SIZE, READ, WRITE  # noqa F401
from . import NaclFile as _NaclFile


class NaclFile(ZstdCofferFile):
    coffer_class = _NaclFile
    _encrypted_attr = 'nacl_file'

    def __init__(self, filename=None, mode='r', fileobj=None, secret_key=None, **kwargs):
        """``kwargs``: those of :class:`naclfile.NaclFile`, ``level_or_option``,
        ``zstd_dict`` and the other arguments of ``pyzstd.ZstdFile``."""
        super().__init__(filename, mode, fileobj=fileobj, secret_key=secret_key, **kwargs)

    def __repr__(self):
        s = repr(self.nacl_file)
        return '<ZstdNaclFile ' + s[1:-1] + ' ' + hex(id(self)) + '>'


def open(filename, mode="rb", secret_key=None, encoding=None, errors=None, newline=None, **kwargs):
    """Open a zstd NaCl file in binary or text mode."""
    return open_zstd(NaclFile, filename, mode=mode, encoding=encoding, errors=errors,
        newline=newline, secret_key=secret_key, **kwargs)
