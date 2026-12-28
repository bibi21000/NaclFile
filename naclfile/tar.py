""" TarFile interface.

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import io
import tarfile

from cofferfile import AbortOnErrorMixin, SafeExtractionMixin, _open_cls

from . import APPEND, CHUNK_SIZE, EXCLUSIVE, MAX_CHUNK_SIZE, READ, WRITE  # noqa F401
from .zstd import NaclFile as ZstdNaclFile


class TarFile(AbortOnErrorMixin, SafeExtractionMixin, tarfile.TarFile):
    """Based on TarFfile with encryption"""

    _encrypted_attr = 'nacl_file'
    # Safe extract()/extractall() : no path traversal, no absolute path, no link
    # outside the destination (see cofferfile.SafeExtractionMixin).

    def __init__(self, name=None, mode='r', fileobj=None, secret_key=None, **kwargs):
        """Init the TarZstdNaclFile"""
        level_or_option = kwargs.pop('level_or_option', None)
        zstd_dict = kwargs.pop('zstd_dict', None)
        chunk_size = kwargs.pop('chunk_size', CHUNK_SIZE)
        kwargs.pop('cryptor', None)
        format_version = kwargs.pop('format_version', None)
        allow_legacy = kwargs.pop('allow_legacy', True)
        max_chunk_size = kwargs.pop('max_chunk_size', MAX_CHUNK_SIZE)
        atomic = kwargs.pop('atomic', False)
        verify_append = kwargs.pop('verify_append', True)
        permissions = kwargs.pop('permissions', None)
        nofollow = kwargs.pop('nofollow', False)
        # What is left in kwargs is for tarfile, except the options of the encrypted file
        nacl_options = {key: kwargs.pop(key) for key in ('write_buffer_size',) if key in kwargs}
        if not mode.startswith('r'):
            # Opening truncates (or extends) the file: try the tarfile arguments on a
            # scratch buffer first, so that a bad one destroys nothing
            tarfile.TarFile(fileobj=io.BytesIO(), mode='w', **kwargs).close()
        self.nacl_file = ZstdNaclFile(name, mode, fileobj=fileobj,
            secret_key=secret_key, level_or_option=level_or_option,
                zstd_dict=zstd_dict, chunk_size=chunk_size, **nacl_options,
            format_version=format_version, allow_legacy=allow_legacy, max_chunk_size=max_chunk_size,
            atomic=atomic, verify_append=verify_append,
            permissions=permissions, nofollow=nofollow)
        try:
            super().__init__(fileobj=self.nacl_file, mode=mode.replace('b', ''), **kwargs)

        except BaseException:
            # Never seal or commit a half built file. Not for a plain append:
            # aborting it would leave the existing file without its end marker
            if atomic or not mode.startswith('a'):
                self.nacl_file.abort()
            self.nacl_file.close()
            raise

    def close(self):
        """Close the TarZstdNaclFile"""
        done = False
        try:
            super().close()
            done = True
        finally:
            if self.nacl_file is not None:
                if not done:
                    # The end of the archive is not written: never seal, never commit
                    self.nacl_file.abort()
                self.nacl_file.close()

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            # On an exception tarfile marks the archive closed without closing
            # the file object: release it (it is already aborted)
            if exc_type is not None:
                self.nacl_file.close()

    def __repr__(self):
        s = repr(self.nacl_file)
        return '<TarZstdNacl ' + s[1:-1] + ' ' + hex(id(self)) + '>'

def open(filename, mode="rb", secret_key=None,
        chunk_size=CHUNK_SIZE,
        level_or_option=None, zstd_dict=None,
        **cryptor_args):
    """Open a file in binary or text mode.

    The filename argument can be an actual filename (a str or bytes object), or
    an existing file object to read from or write to.

    The mode argument can be "r", "rb", "w", "wb", "x", "xb", "a" or "ab" for
    binary mode.

    """
    return _open_cls(filename, mode=mode,
        chunk_size=chunk_size, secret_key=secret_key,
        coffer_cls = TarFile,
        level_or_option=level_or_option, zstd_dict=zstd_dict,
        cryptor='nacl', **cryptor_args)
