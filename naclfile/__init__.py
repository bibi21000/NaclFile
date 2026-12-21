"""

.. include:: ../README.md
   :start-line: 1


"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

from types import MappingProxyType

from cofferfile import (  # noqa F401
    APPEND,
    CHUNK_SIZE,
    EXCLUSIVE,
    MAX_CHUNK_SIZE,
    READ,
    WRITE,
    WRITE_BUFFER_SIZE,
    AuthenticationError,
    Cryptor,
    EncryptFile,
    _open_t,
)
from cofferfile.decorator import reify
from cofferfile.kdf import KdfProfiles

__all__ = ["AuthenticationError", "NaclCryptor", "NaclFile", "open"]

class NaclFile(EncryptFile):
    """
    `naclfile.zstd`
    `naclfile.tar`
    """
    def __init__(self, filename=None, mode=None, fileobj=None,
            chunk_size=CHUNK_SIZE, write_buffer_size=WRITE_BUFFER_SIZE,
            secret_key=None, format_version=None, allow_legacy=True,
            atomic=False, verify_append=True, permissions=None, nofollow=False,
            max_chunk_size=MAX_CHUNK_SIZE,
        ):
        """Constructor for the NaclFile class.

        At least one of fileobj and filename must be given a
        non-trivial value.

        The new class instance is based on fileobj, which can be a regular
        file, an io.BytesIO object, or any other object which simulates a file.
        It defaults to None, in which case filename is opened to provide
        a file object.

        When fileobj is not None, the filename argument is not opened: it is
        only used as the name of the file object. It defaults to the name of
        fileobj, if discernible; otherwise, it defaults to the empty string.

        The mode argument can be any of 'r', 'rb', 'a', 'ab', 'w', 'wb', 'x', or
        'xb' depending on whether the file will be read or written.  The default
        is the mode of fileobj if discernible; otherwise, the default is 'rb'.
        A mode of 'r' is equivalent to one of 'rb', and similarly for 'w' and
        'wb', 'a' and 'ab', and 'x' and 'xb'.

        The secret_key argument is the 32 bytes key (``bytes``, the size of
        ``nacl.secret.SecretBox.KEY_SIZE``) used to crypt/decrypt data, for
        example the one made by :meth:`NaclCryptor.derive`.

        Encryption is done by chunks to reduce memory footprint. The default
        chunk_size is 64KB.

        ``atomic``, ``verify_append``, ``permissions`` and ``nofollow`` are
        handled by :class:`cofferfile.EncryptFile` (see its documentation):
        write to a temporary file renamed on close, check the existing file
        before appending, mode of the created file, and refusal of symbolic
        links.

        ``allow_legacy`` (reading, default ``True``) accepts the files written before
        cipher suite 1. Their chunks have no authenticated sequence number or end
        marker, and the header of the chunks written by 1.0.x is not authenticated:
        while it is ``True``, a valid legacy chunk can be replayed or spliced before or
        after a current stream, and anybody who can modify a file written by 1.0.x can
        drop or reorder its chunks without the key. Pass ``allow_legacy=False`` for
        files you do not trust, or once your files were rewritten in the current
        format: a legacy chunk then raises :class:`cofferfile.LegacyFormatError`.

        ``permissions`` is ``None`` or an ``int`` between 0 and 0o777 (``ValueError``
        otherwise, before any file is touched).

        ``max_chunk_size`` (reading) is the biggest encrypted chunk accepted, 64 MiB by
        default. An encrypted chunk is 98 bytes bigger than the data it holds (24 of
        nonce, 16 of tag, 32 of copy of the header and 26 of chunk header): it must be at
        least ``chunk_size + 98``. A reader allocates a chunk *before* it can authenticate it: lower it
        (for example ``max_chunk_size=1024 * 1024``) when you open files you do not
        trust and know the ``chunk_size`` they were written with. A file written with a
        bigger ``chunk_size`` is then refused.

        A chunk which fails authentication (wrong key, modified data or
        header) raises :class:`AuthenticationError`.
        """
        super().__init__(filename=filename, mode=mode, fileobj=fileobj,
            chunk_size=chunk_size, write_buffer_size=write_buffer_size,
            cryptor='nacl', secret_key=secret_key,
            format_version=format_version, allow_legacy=allow_legacy,
            atomic=atomic, verify_append=verify_append,
            permissions=permissions, nofollow=nofollow,
            max_chunk_size=max_chunk_size)

    def __repr__(self):
        s = repr(self.myfileobj)
        return '<NaclFile ' + s[1:-1] + ' ' + hex(id(self)) + '>'

class NaclCryptor(Cryptor):
    """NaCl SecretBox (XSalsa20-Poly1305), chunk by chunk.

    SecretBox has no associated data, so the header of a chunk can not be bound
    the way an AEAD does. Suite 1 puts a copy of the header (format version,
    cipher suite: ``Cryptor.header_aad``) at the start of the encrypted data,
    where the Poly1305 tag authenticates it, and the reader checks that it
    equals the header it found next to the chunk. A modified header fails the
    authentication (``AuthenticationError``). Cost: 32 bytes per chunk.

    Suite 0: the header is not authenticated (files written by the previous
    releases, still readable).
    """

    SUITE_VERSION = 1
    AAD_SUITE = 1

    @reify
    def _imp_hmac(cls):
        """Lazy loader for hmac"""
        import importlib
        return importlib.import_module('hmac')

    @reify
    def _imp_nacl_secret(cls):
        """Lazy loader for nacl.secret"""
        import importlib
        return importlib.import_module('nacl.secret')

    @reify
    def _imp_nacl_exceptions(cls):
        """Lazy loader for nacl.exceptions"""
        import importlib
        return importlib.import_module('nacl.exceptions')

    @reify
    def _imp_nacl_utils(cls):
        """Lazy loader for nacl.utils"""
        import importlib
        return importlib.import_module('nacl.utils')

    @reify
    def _imp_nacl_pwhash_argon2i(cls):
        """Lazy loader for nacl.pwhash.argon2i"""
        import importlib
        return importlib.import_module('nacl.pwhash.argon2i')

    @reify
    def _imp_nacl_pwhash_argon2id(cls):
        """Lazy loader for nacl.pwhash.argon2id"""
        import importlib
        return importlib.import_module('nacl.pwhash.argon2id')

    # ~ @reify
    # ~ def _imp_nacl_pwhash_scrypt(cls):
        # ~ """Lazy loader for nacl.pwhash.scrypt"""
        # ~ import importlib
        # ~ return importlib.import_module('nacl.pwhash.scrypt')

    def __init__(self, secret_key=None, **kwargs):
        super().__init__(**kwargs)
        if secret_key is None:
            raise ValueError(f"Invalid secret_key: {secret_key!r}")
        self.secret = self._imp_nacl_secret.SecretBox(secret_key)

    KDF_FLOOR_KEYS = ('ops', 'mem')

    KDF_PROFILES = KdfProfiles({
        # Frozen profiles: never edit one, add a new one (see UPGRADING.md).
        # The values are literals on purpose: libsodium constants may change.
        # 1: first releases, argon2i SENSITIVE (8 passes, 512 MiB).
        1: {'algo': 'argon2i', 'ops': 8, 'mem': 536870912, 'key_len': 32, 'salt_len': 16},
        # 2: argon2id MODERATE (3 passes, 256 MiB).
        2: {'algo': 'argon2id', 'ops': 3, 'mem': 268435456, 'key_len': 32, 'salt_len': 16},
        # 3: argon2id (RFC 9106) with at least the cost of every previous
        # profile: the 8 passes of profile 1 and twice the memory of profile 2
        # (8 passes, 512 MiB: fits in machines with 1 GiB of memory).
        3: {'algo': 'argon2id', 'ops': 8, 'mem': 536870912, 'key_len': 32, 'salt_len': 16},
    }, default=3)

    # Limits used when only the algorithm is given (as before the profiles)
    _ALGO_LIMITS = MappingProxyType({'argon2id': (3, 268435456), 'argon2i': (8, 536870912)})

    @classmethod
    def derive(cls, password, salt=None, key_len=None, ops=None, mem=None,
            algo=None, *, profile=None, normalize=None, allow_weak=False):
        """Derive a key from password (experimental)
        See https://pynacl.readthedocs.io/en/latest/password_hashing/#key-derivation

        The parameters come from the KDF profile (see ``KDF_PROFILES``). The
        default profile is the strongest one (argon2id, RFC 9106);
        ``profile=2`` derives again the key of the previous release (argon2id
        MODERATE) and ``profile=1`` the one of the first releases (argon2i).
        Explicit ``key_len``, ``ops``, ``mem`` and ``algo`` override the
        profile; ``ops`` and ``mem`` are refused below the weakest frozen profile
        (3 passes, 256 MiB, see ``kdf_floors()``) unless ``allow_weak=True``. When only ``algo`` is given and is not the one of the
        profile, the limits of the algorithm are used (3 passes / 256 MiB for
        argon2id, 8 passes / 512 MiB for argon2i).

        An empty password is refused. ``normalize`` (``'NFC'``...) applies a
        Unicode normalization to a ``str`` password, see ``Cryptor.derive``.

        The profile and the salt are not stored in the encrypted file: keep
        them with it. Returns ``(salt, key)``.
        """
        if algo is not None and algo not in cls._ALGO_LIMITS:
            raise ValueError(f"Invalid algo: {algo!r} (argon2id or argon2i)")
        cls._check_kdf_floors(allow_weak, ops=ops, mem=mem)
        base = cls.kdf_params(profile)
        if algo is not None and algo != base['algo'] and ops is None and mem is None:
            ops, mem = cls._ALGO_LIMITS[algo]
        params = cls.kdf_params(profile, key_len=key_len, ops=ops, mem=mem, algo=algo,
            normalize=normalize)
        # SecretBox only accepts 32-byte keys. Reject incompatible overrides
        # before doing the expensive Argon2 derivation.
        secretbox_key_size = cls._imp_nacl_secret.SecretBox.KEY_SIZE
        if params['key_len'] != secretbox_key_size:
            raise ValueError(
                f"Invalid key_len: {params['key_len']!r} "
                f"(NaCl SecretBox requires {secretbox_key_size} bytes)")
        if params['algo'] == 'argon2id':
            kdf_mod = cls._imp_nacl_pwhash_argon2id
        else:
            kdf_mod = cls._imp_nacl_pwhash_argon2i
        # Match the shared CofferFile bytes-like salt contract, then enforce
        # libsodium's stricter, exact 16-byte Argon2 salt requirement.
        salt = cls._derive_salt(salt, params)
        if len(salt) != kdf_mod.SALTBYTES:
            raise ValueError(
                f"Invalid salt length: expected {kdf_mod.SALTBYTES} bytes, got {len(salt)}")
        password = cls._password_bytes(password, params.get('normalize'))
        return salt, kdf_mod.kdf(params['key_len'], password, salt,
            opslimit=params['ops'], memlimit=params['mem'])

    def auth_errors(self):
        # CryptoError: bad MAC. ValueError: chunk too short to hold nonce and MAC.
        return (self._imp_nacl_exceptions.CryptoError, ValueError)

    def _decrypt(self, chunk):
        return self.secret.decrypt(chunk)

    def _encrypt(self, chunk):
        return self.secret.encrypt(chunk)

    def _decrypt_suite_0(self, chunk):
        # Suite 0: no header in the data. A suite-1 chunk whose header words were
        # rewritten to 0 would come out here with the copy of its header in front
        # of the data (finding v2-C-1): refuse it.
        return self._refuse_header_copy(self._decrypt(chunk))

    def _encrypt_aad(self, chunk, aad):
        return self.secret.encrypt(aad + chunk)

    def _decrypt_aad(self, chunk, aad):
        plain = self.secret.decrypt(chunk)
        if not self._imp_hmac.compare_digest(plain[:len(aad)], aad):
            # Authentic data, but written under another header
            raise self._imp_nacl_exceptions.CryptoError("Header does not match the authenticated one")
        return plain[len(aad):]


def open(filename, mode="rb", secret_key=None,
         encoding=None, errors=None, newline=None,
         chunk_size=CHUNK_SIZE, format_version=None, allow_legacy=True,
         atomic=False, verify_append=True, permissions=None, nofollow=False,
         max_chunk_size=MAX_CHUNK_SIZE):
    """Open an Nacl file in binary or text mode.

    The filename argument can be an actual filename (a str or bytes object), or
    an existing file object to read from or write to.

    The mode argument can be "r", "rb", "w", "wb", "x", "xb", "a" or "ab" for
    binary mode, or "rt", "wt", "xt" or "at" for text mode. The default mode is
    "rb".

    For binary mode, this function is equivalent to the NaclFile constructor:
    NaclFile(filename, mode, secret_key). In this case, the encoding, errors
    and newline arguments must not be provided.

    For text mode, a NaclFile object is created, and wrapped in an
    io.TextIOWrapper instance with the specified encoding, error handling
    behavior, and line ending(s).

    Encryption is done by chunks to reduce memory footprint. The default
    chunk_size is 64KB.

    Files are written with the chunk format ``format_version`` (default: the
    current one). Older files are read unless ``allow_legacy=False``.

    ``atomic``, ``verify_append``, ``permissions`` and ``nofollow`` are
    described in :class:`cofferfile.EncryptFile`.

    ``max_chunk_size`` is the biggest encrypted chunk a reader accepts (default 64 MiB,
    see :class:`cofferfile.Cryptor`): lower it to bound the memory used before a
    chunk is authenticated.
    """
    return _open_t(filename, mode=mode,
         encoding=encoding, errors=errors, newline=newline,
         chunk_size=chunk_size,
         cryptor='nacl', secret_key=secret_key,
         format_version=format_version, allow_legacy=allow_legacy,
         atomic=atomic, verify_append=verify_append,
         permissions=permissions, nofollow=nofollow,
         max_chunk_size=max_chunk_size)
