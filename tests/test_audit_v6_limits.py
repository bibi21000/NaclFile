"""Boundary and adversarial tests added by the audit v6.0 (Claude Sonnet 5.5, 2026-12-20).

The tests of the engine (``cofferfile``) and of the changes of 2.0.2 already exist in
``test_cofferfile_2_0_2.py``; the ones below add what was missing: the exact limits of the
format, exhaustive sweeps of the integrity of a file, the NaCl specifics (copy of the header in
the data), the real files written by the previous releases, known answers of the KDF, appending,
hostile tar archives, and reads and seeks checked against a model.

Conventions
-----------
* Plain tests pin a guarantee.
* ``known_risk`` tests *characterize* a behavior the audit reports as a risk but that is by
  design today. They fail the day the behavior changes: update the test and AUDITS.md together.
* ``xfail(strict=True)`` tests (none today) state the *desired* behavior of an open finding.

Run only these tests: ``pytest tests/test_audit_v6_limits.py --no-cov``.
"""
import gc
import io
import os
import random
import stat
import struct
import tarfile
import threading
import tracemalloc
import warnings

import pytest
from cofferfile import (
    META_SIZE,
    UnpatchedTarfileWarning,
    read_format_info,
)
from cofferfile.errors import (
    AuthenticationError,
    CofferError,
    IntegrityError,
    LegacyFormatError,
    TruncatedError,
    UnsafeExtractionError,
    UnsupportedVersionError,
)

import naclfile
from naclfile import MAX_CHUNK_SIZE, NaclCryptor, NaclFile

KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))

# 24 bytes of nonce + 16 of Poly1305 tag (SecretBox), plus the copy of the header (32 bytes,
# NaCl has no associated data) and the 26 bytes of the version 1 chunk header (version, stream
# id, counter, flags) which are part of the encrypted data.
# Format 2: SecretBox overhead (24) + nonce (16) + META_SIZE (32) + inner header (34) + header copy (16)
CHUNK_OVERHEAD = 122
RESERVED_BYTES = range(12, 32)   # header words 3..7: written as 0, refused when not 0


@pytest.fixture
def fast_cryptor(monkeypatch):
    """The exhaustive tests open thousands of files: skip the entry point lookup (about 6 ms per
    open() with 200 installed distributions). The lookup itself is covered by every other test."""
    monkeypatch.setattr(NaclFile, "cryptor_factory", classmethod(lambda cls, name=None: NaclCryptor))


class Keep(io.BytesIO):
    """A BytesIO which survives close(), to read back what a NaclFile wrote."""

    def close(self):
        pass


def encrypt(data, chunk_size=64, key=KEY, **kwargs):
    out = Keep()
    with NaclFile(fileobj=out, mode="wb", secret_key=key, chunk_size=chunk_size, **kwargs) as f:
        f.write(data)
    return out.getvalue()


def decrypt(blob, key=KEY, **kwargs):
    with NaclFile(fileobj=io.BytesIO(blob), mode="rb", secret_key=key, **kwargs) as f:
        return f.read()


def split_chunks(blob):
    """The chunks (header included) of a file, as a list of bytes."""
    chunks, pos = [], 0
    while pos < len(blob):
        size = struct.unpack_from("<I", blob, pos)[0]
        chunks.append(blob[pos:pos + META_SIZE + size])
        pos += META_SIZE + size
    return chunks


def mode_of(path):
    return stat.S_IMODE(os.stat(path).st_mode)


# ----------------------------------------------------------------------------------------
# Size boundaries of the format
# ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("plain_size", [1, 2, 63, 64, 65, 4096])
def test_max_chunk_size_is_inclusive_and_overhead_is_122_bytes(plain_size):
    """``max_chunk_size`` must be >= chunk_size + 122 (the reader accepts a chunk of exactly
    ``max_chunk_size`` bytes and refuses one more)."""
    blob = encrypt(b"x" * plain_size, chunk_size=plain_size)
    encrypted = struct.unpack_from("<I", blob, 0)[0]
    assert encrypted == plain_size + CHUNK_OVERHEAD
    assert decrypt(blob, max_chunk_size=encrypted) == b"x" * plain_size
    with pytest.raises(ValueError, match="too large"):
        decrypt(blob, max_chunk_size=encrypted - 1)


@pytest.mark.parametrize("size", [MAX_CHUNK_SIZE + 1, 2 ** 31, 2 ** 32 - 1])
def test_header_announcing_more_than_the_limit_is_refused_before_the_payload(size):
    header = struct.pack("<8I", size, 1, 1, 0, 0, 0, 0, 0)
    with pytest.raises(ValueError, match="too large"):
        decrypt(header)           # not even one byte of payload is needed to refuse


def test_header_announcing_exactly_the_limit_waits_for_the_payload():
    header = struct.pack("<8I", MAX_CHUNK_SIZE, 1, 1, 0, 0, 0, 0, 0)
    with pytest.raises(TruncatedError):
        decrypt(header + b"\0" * 100)


def test_writer_chunk_size_upper_bound_is_inclusive():
    """A file we write must be readable with the default max_chunk_size (64 MiB)."""
    half = MAX_CHUNK_SIZE // 2
    NaclFile(fileobj=Keep(), mode="wb", secret_key=KEY, chunk_size=half, write_buffer_size=1024).abort()
    with pytest.raises(ValueError, match="maximum"):
        NaclFile(fileobj=Keep(), mode="wb", secret_key=KEY, chunk_size=half + 1)


def test_empty_plaintext_is_one_authenticated_marker_and_reads_back_empty():
    blob = encrypt(b"")
    assert len(blob) == META_SIZE + CHUNK_OVERHEAD == 154
    assert decrypt(blob) == b""


@pytest.mark.parametrize("size", [0, 1, 4, 31])
def test_zero_byte_and_partial_header_files_are_truncated_not_empty(size):
    """A file cut to 0 bytes must not pass for an empty file."""
    real = encrypt(b"important data " * 10)
    with pytest.raises(TruncatedError):
        decrypt(real[:size], allow_legacy=False)


@pytest.mark.parametrize("payload", [0, 1, 15, 16, 39, 40])
def test_a_chunk_too_short_to_hold_the_nonce_and_the_tag_fails_authentication(payload):
    """SecretBox needs 24 + 16 bytes: shorter chunks must be an AuthenticationError (PyNaCl
    raises its own TypeError / ValueError, which are also CryptoError)."""
    header = struct.pack("<8I", payload, 1, 1, 0, 0, 0, 0, 0)
    with pytest.raises(AuthenticationError):
        decrypt(header + b"\0" * payload)


@pytest.mark.parametrize("fmt, suite", [
    (2, 1), (255, 1), (2 ** 32 - 1, 1),      # unknown chunk format
    (1, 2), (1, 2 ** 32 - 1)])               # unknown cipher suite
def test_unknown_format_or_suite_words_are_refused_as_unsupported(fmt, suite):
    blob = bytearray(encrypt(b"data"))
    struct.pack_into("<II", blob, 4, fmt, suite)
    with pytest.raises(UnsupportedVersionError):
        decrypt(bytes(blob))


# ----------------------------------------------------------------------------------------
# Integrity of the stream: exhaustive mutations of a small file
# ----------------------------------------------------------------------------------------

PLAIN_SMALL = bytes(range(20))


@pytest.fixture(scope="module")
def small_blob():
    return encrypt(PLAIN_SMALL, chunk_size=7)


def test_every_single_bit_flip_is_detected(small_blob, fast_cryptor):
    """Every bit of the file is covered: by the Poly1305 tag, by the copy of the header, or, for
    the 5 reserved words of each header, by their refusal when they are not 0."""
    reserved, start = set(), 0
    for chunk in split_chunks(small_blob):
        reserved.update(start + offset for offset in RESERVED_BYTES)
        start += len(chunk)
    for offset in range(len(small_blob)):
        for bit in range(8):
            mutated = bytearray(small_blob)
            mutated[offset] ^= 1 << bit
            try:
                result = decrypt(bytes(mutated))
            except (CofferError, ValueError, EOFError) as error:
                if offset in reserved:
                    assert isinstance(error, UnsupportedVersionError), (offset, bit, error)
                continue
            pytest.fail(f"modification accepted (byte {offset}, bit {bit}): {result!r}")


def test_truncation_at_every_offset_is_detected(small_blob, fast_cryptor):
    """Including the cuts exactly on a chunk boundary (the end marker is what detects them)."""
    for size in range(len(small_blob)):
        with pytest.raises((TruncatedError, IntegrityError)):
            decrypt(small_blob[:size], allow_legacy=False)


def test_chunks_of_a_file_written_with_another_key_are_refused(small_blob):
    foreign = split_chunks(encrypt(PLAIN_SMALL, chunk_size=7, key=OTHER_KEY))
    mixed = split_chunks(small_blob)
    mixed[1] = foreign[1]
    with pytest.raises(AuthenticationError):
        decrypt(b"".join(mixed))


def test_reader_never_delivers_data_after_a_corrupted_chunk():
    """A caller which catches the error and keeps reading must not skip the bad chunk."""
    data = bytes(range(256)) * 4
    chunks = split_chunks(encrypt(data, chunk_size=100))
    bad = bytearray(chunks[3])
    bad[META_SIZE + 5] ^= 1
    chunks[3] = bytes(bad)
    received = b""
    with NaclFile(fileobj=io.BytesIO(b"".join(chunks)), mode="rb", secret_key=KEY) as f:
        for _ in range(30):
            try:
                piece = f.read(50)
            except (CofferError, ValueError, EOFError):
                continue
            if not piece:
                break
            received += piece
    assert len(received) <= 300                      # never more than the chunks before the bad one
    assert data.startswith(received)


def test_non_zero_reserved_header_words_are_refused(small_blob, tmp_path):
    """The file is not malleable: a hash of it is an integrity check, and the 20 bytes cannot
    carry hidden data. A release which gives the words a meaning is not silently misread."""
    for offset in RESERVED_BYTES:
        mutated = bytearray(small_blob)
        mutated[offset] = 0xAB
        with pytest.raises(UnsupportedVersionError, match="reserved"):
            decrypt(bytes(mutated))
    hostile = bytearray(small_blob)
    struct.pack_into("<I", hostile, 0, 2 ** 31)
    with pytest.raises(ValueError, match="too large"):
        decrypt(bytes(hostile))
    hostile[31] = 1
    with pytest.raises(UnsupportedVersionError, match="reserved"):
        decrypt(bytes(hostile))
    last = len(small_blob) - len(split_chunks(small_blob)[-1])
    damaged = bytearray(small_blob)
    damaged[last + 20] = 7
    path = tmp_path / "reserved.enc"
    path.write_bytes(bytes(damaged))
    with pytest.raises(UnsupportedVersionError, match="reserved"):
        naclfile.open(str(path), "ab", secret_key=KEY)
    assert path.read_bytes() == bytes(damaged)


def test_whole_streams_with_the_same_key_concatenate_by_design(small_blob):
    """Documented in SECURITY.md: the key is the only identity of a stream."""
    assert decrypt(small_blob + small_blob) == PLAIN_SMALL * 2
    with pytest.raises(AuthenticationError):
        decrypt(small_blob + encrypt(PLAIN_SMALL, chunk_size=7, key=OTHER_KEY))


# ----------------------------------------------------------------------------------------
# NaCl specifics: SecretBox has no associated data, the header is copied into the data
# ----------------------------------------------------------------------------------------

def _first_chunk_under_another_header_copy(blob, copy):
    """A chunk whose tag is VALID (the attacker holds the key here) but whose copy of the header
    is not the one of the header next to it: ``_decrypt_aad`` must refuse it."""
    chunks = split_chunks(blob)
    secret = NaclCryptor(secret_key=KEY).secret
    plain = secret.decrypt(chunks[0][META_SIZE:])
    payload = secret.encrypt(copy + plain[META_SIZE:])
    chunks[0] = struct.pack("<8I", len(payload), 1, 1, 0, 0, 0, 0, 0) + payload
    return b"".join(chunks)


@pytest.mark.parametrize("copy", [
    NaclCryptor.header_aad(1, 0), NaclCryptor.header_aad(0, 1), NaclCryptor.header_aad(0, 0),
    NaclCryptor.header_aad(1, 2), bytes(META_SIZE), b"\xff" * META_SIZE],
    ids=["fmt1-suite0", "fmt0-suite1", "fmt0-suite0", "fmt1-suite2", "zeros", "ones"])
def test_authentic_data_under_another_copy_of_the_header_is_refused(copy):
    blob = _first_chunk_under_another_header_copy(encrypt(b"x" * 100, chunk_size=50), copy)
    with pytest.raises(AuthenticationError, match="Header does not match"):
        decrypt(blob)


def test_the_genuine_copy_of_the_header_is_accepted():
    """Control of the helper above: with the right copy the same chunk reads back."""
    blob = _first_chunk_under_another_header_copy(encrypt(b"x" * 100, chunk_size=50), NaclCryptor.header_aad(1, 1))
    assert decrypt(blob) == b"x" * 100


@pytest.mark.parametrize("words", [(1, 0), (0, 0), (0, 1)], ids=["suite->0", "format+suite->0", "format->0"])
def test_a_current_file_whose_header_is_downgraded_fails_authentication_even_by_default(words):
    """Files written by 2.0 (suite 1) carry a copy of their header: immune to the downgrade."""
    chunks = [bytearray(c) for c in split_chunks(encrypt(PLAIN_SMALL, chunk_size=7))]
    for chunk in chunks:
        struct.pack_into("<II", chunk, 4, *words)
    forged = b"".join(bytes(c) for i, c in enumerate(chunks) if i != 2)
    with pytest.raises(AuthenticationError):
        decrypt(forged)


def test_suite_rewritten_to_0_is_reported_as_a_downgrade_attempt():
    chunks = [bytearray(c) for c in split_chunks(encrypt(PLAIN_SMALL, chunk_size=7))]
    for chunk in chunks:
        struct.pack_into("<I", chunk, 8, 0)
    with pytest.raises(AuthenticationError, match="downgrade"):
        decrypt(b"".join(bytes(c) for c in chunks))


# ----------------------------------------------------------------------------------------
# Real files written by the previous releases (PyPI, run for real)
# ----------------------------------------------------------------------------------------

OLD_PLAIN = b"old release data " * 6

# naclfile 0.0.6 + cofferfile 0.0.10, key bytes(range(32)), chunk_size=50: format 0, cipher suite 0.
OLD_0_0_6 = bytes.fromhex(
    "5a000000000000000000000000000000000000000000000000000000000000007a14e4396c6b0d3f0ac228d4b6b5e614"
    "9aa461ef450b18ffc9d75a64b0e16ce17f1a240b693bc08b2efe62fd355d78b53e04af2be49b0a039f955fec25c8d2a2"
    "0bc5b6679c968cffec98405360b3ecda0618f60eb7ee69c587db5a000000000000000000000000000000000000000000"
    "00000000000000000000caf618903a0041a359770ed9fdaf2ac571c670c1cbb14b589ba3a986598f4cd7db39a87ca4ab"
    "d8ba255004a8632bc2673b108599d7ffcaef7c483a2f0b13699091b5b366e17e3736212ab3c84f99b06f397524e11217"
    "99f6bc5e2a00000000000000000000000000000000000000000000000000000000000000d58f44dfa2cf6815674c5b50"
    "759ba6f14e221aa0eb88f2639c106d211eddc062169ee68a4a730d468b0a"
)
# naclfile 1.0.1 + cofferfile 1.0.1, key bytes(range(32)), chunk_size=50: format 1, cipher suite 0.
OLD_1_0_1 = bytes.fromhex(
    "7400000001000000000000000000000000000000000000000000000000000000518d7563dae9a366b1b3cf1893ba8b60"
    "597865af2cfdda4d6ac94a13b27c6a90b5997f38641a74a07abbc9cf614811cc9917c070b7d8684ec657e08aabdc9bba"
    "9b30b6730c246b930cd8778804fdde0565ce7aba2a77700b1326b7d3c2b04a027323f4d07885508fecd4a4aaf18255e7"
    "591ca3247400000001000000000000000000000000000000000000000000000000000000466e694b1bf2079889df980d"
    "a08bdf3e5f326965c4ca3191589793f3d6d7c30fd32243e830f6f49edec0f74465bbd357c6bed2e8c29a378912188e07"
    "7112e25d750c8dc7f8b4e767ba80f39cd27e185047a6ba48fe78a09974e8d787d2313ae17a63d3e029a6e770bc0d23ab"
    "d7ce50f1aafc86f44400000001000000000000000000000000000000000000000000000000000000c31d708a64927a36"
    "a8ce5382ac9d8c480d47c1a03c27a26d1c96193956614778dc8630bba73479234476ebcb258763614923e6d8e4ab2f89"
    "f3f229185b60de34601f76c842000000010000000000000000000000000000000000000000000000000000004d1d3d12"
    "17b1d831e5f26d0c07242ca5956eeeeaaa9f9a7097bc0c43eda4ac8950d5fcaf313d3b0465bb527968d56883f607bf32"
    "677a47477a029d3c0fd80c11c6cc"
)


@pytest.mark.parametrize("blob, formats, strict_ok", [
    (OLD_0_0_6, (0,), False), (OLD_1_0_1, (1,), True)], ids=["0.0.6", "1.0.1"])
def test_files_written_by_real_old_releases_are_readable(blob, formats, strict_ok):
    """Their reserved header words are 0 (the refusal of non-zero words does not hurt them) and
    they stay readable by default. Only the format 0 of the first releases is refused by
    allow_legacy=False."""
    info = read_format_info(io.BytesIO(blob))
    assert (info.format_versions, info.suite_versions) == (formats, (0,))
    assert all(not any(struct.unpack_from("<5I", chunk, 12)) for chunk in split_chunks(blob))
    assert decrypt(blob) == OLD_PLAIN
    if strict_ok:
        assert decrypt(blob, allow_legacy=False) == OLD_PLAIN
    else:
        with pytest.raises(LegacyFormatError):
            decrypt(blob, allow_legacy=False)


def test_read_format_info_tells_the_files_to_rewrite():
    """Without the key: suite 0 means the header of the chunks is not authenticated."""
    current = read_format_info(io.BytesIO(encrypt(b"data")))
    assert (current.format_versions, current.suite_versions) == ((2,), (1,))
    assert not current.has_legacy


def _downgraded(blob, drop=None):
    """What an attacker without the key can do: write 0 in the format word of every chunk."""
    chunks = [bytearray(c) for c in split_chunks(blob)]
    for chunk in chunks:
        struct.pack_into("<I", chunk, 4, 0)
    return b"".join(bytes(c) for i, c in enumerate(chunks) if i != drop)


def test_downgrade_of_a_suite_0_file_is_accepted_by_default_known_risk():
    """known_risk (NACL-6-01): a chunk of a suite 0 file (written by 1.0.x) has an unauthenticated
    header. With allow_legacy=True an attacker without the key turns every chunk into
    a 'legacy' one: no sequence check, chunks can be dropped, and the 26 bytes of the inner
    header pollute the data. Mitigation today: allow_legacy=False (next test)."""
    result = decrypt(_downgraded(OLD_1_0_1, drop=1))
    assert result != OLD_PLAIN
    assert len(result) > len(OLD_PLAIN) - 50          # a chunk of 50 bytes was dropped, 26 per chunk added


def test_downgrade_of_a_suite_0_file_is_refused_with_allow_legacy_false():
    with pytest.raises(LegacyFormatError):
        decrypt(_downgraded(OLD_1_0_1, drop=1), allow_legacy=False)


# ----------------------------------------------------------------------------------------
# Key derivation: known answers (frozen profiles)
# ----------------------------------------------------------------------------------------

KAT_PASSWORD = "correct horse battery staple"
KAT_SALT = bytes(range(16))
# The same keys are derived by the published naclfile 1.0.0 and 1.0.1 (checked), and profile 1
# is also the default key of 0.0.x.
KAT_KEYS = {
    1: "c183a2fb17050f4ba14c06629ab49ccecbc8b5a8db588d65c909ef6a592c5be3",
    2: "aad608b5866cef907f47d5cae529ed01a91301c92c5d5fef46e1a65e394e5742",
    3: "6639864d6679bf2432095781f836ceb2df8a203ccac3ca65e44ed243a899ab70",
}


@pytest.mark.parametrize("profile", [1, 2, 3])
def test_derive_known_answer_and_independent_libsodium_call(profile):
    """Argon2 with 256 or 512 MiB: about 0.4 s for profile 2 and 2 s for the others."""
    params = NaclCryptor.kdf_params(profile)
    salt, key = NaclCryptor.derive(KAT_PASSWORD, KAT_SALT, profile=profile)
    assert salt == KAT_SALT and len(key) == 32
    assert key.hex() == KAT_KEYS[profile]
    module = pytest.importorskip("nacl.pwhash." + params["algo"])
    assert key == module.kdf(32, KAT_PASSWORD.encode(), KAT_SALT, opslimit=params["ops"], memlimit=params["mem"])


def test_kdf_profiles_are_frozen():
    assert NaclCryptor.kdf_params(1) == {"algo": "argon2i", "ops": 8, "mem": 536870912, "key_len": 32, "salt_len": 16}
    assert NaclCryptor.kdf_params(2) == {"algo": "argon2id", "ops": 3, "mem": 268435456, "key_len": 32, "salt_len": 16}
    assert NaclCryptor.kdf_params(3) == {"algo": "argon2id", "ops": 8, "mem": 536870912, "key_len": 32, "salt_len": 16}
    assert NaclCryptor.KDF_PROFILES.default == 3
    assert NaclCryptor.KDF_PROFILES.numbers == (1, 2, 3)


@pytest.mark.parametrize("kwargs, error", [
    ({"ops": 0}, ValueError), ({"mem": 0}, ValueError),             # libsodium: ops >= 1, mem >= 8192
    ({"mem": 2 ** 50}, ValueError), ({"ops": 2 ** 40}, ValueError),  # libsodium upper limits
    ({"ops": 3.0}, TypeError), ({"mem": 8192.0}, TypeError),
    ({"ops": "3"}, TypeError), ({"mem": "8192"}, TypeError),
])
def test_derive_costs_that_libsodium_cannot_run_are_refused_quickly(kwargs, error):
    """Refused before any Argon2 work, with allow_weak so that the floors do not answer first."""
    kwargs = dict({"ops": 1, "mem": 8192}, **kwargs)
    with pytest.raises(error):
        NaclCryptor.derive(KAT_PASSWORD, KAT_SALT, profile=2, allow_weak=True, **kwargs)


def test_derive_accepts_the_smallest_cost_libsodium_runs_when_asked():
    _salt, key = NaclCryptor.derive(KAT_PASSWORD, KAT_SALT, profile=2, ops=1, mem=8192, allow_weak=True)
    assert len(key) == 32 and decrypt(encrypt(b"ok", key=key), key=key) == b"ok"


def test_derive_refuses_a_password_which_is_not_text_and_a_lone_surrogate():
    for password in (None, 123, 1.5, ["a"]):
        with pytest.raises((TypeError, ValueError)):
            NaclCryptor.derive(password, KAT_SALT, profile=2, ops=1, mem=8192, allow_weak=True)
    with pytest.raises(ValueError):
        NaclCryptor.derive("\ud800", KAT_SALT, profile=2, ops=1, mem=8192, allow_weak=True)


# ----------------------------------------------------------------------------------------
# Files: append, invalid arguments, lifecycle
# ----------------------------------------------------------------------------------------

def test_append_with_the_wrong_key_leaves_the_file_byte_identical(tmp_path):
    path = tmp_path / "a.enc"
    with naclfile.open(str(path), "wb", secret_key=KEY) as f:
        f.write(b"hello")
    before = path.read_bytes()
    with pytest.raises(AuthenticationError):
        naclfile.open(str(path), "ab", secret_key=OTHER_KEY)
    assert path.read_bytes() == before


def test_append_is_refused_when_exactly_the_end_marker_chunk_is_missing(tmp_path):
    """An interrupted writer: every chunk is whole but the stream was never sealed."""
    unsealed = b"".join(split_chunks(encrypt(b"x" * 100, chunk_size=64))[:-1])
    path = tmp_path / "unsealed.enc"
    path.write_bytes(unsealed)
    with pytest.raises(TruncatedError):
        naclfile.open(str(path), "ab", secret_key=KEY)
    assert path.read_bytes() == unsealed


def test_append_twice_reads_back_the_concatenation(tmp_path):
    path = str(tmp_path / "ab.enc")
    for part in (b"one,", b"two,", b"three"):
        with naclfile.open(path, "ab", secret_key=KEY) as f:
            f.write(part)
    with naclfile.open(path, "rb", secret_key=KEY) as f:
        assert f.read() == b"one,two,three"


@pytest.mark.parametrize("kwargs", [
    {"chunk_size": 0}, {"chunk_size": -1}, {"chunk_size": True}, {"chunk_size": 1.5},
    {"max_chunk_size": 0}, {"write_buffer_size": 0}, {"format_version": 99},
    {"secret_key": None}, {"secret_key": b"x" * 31}, {"secret_key": b"x" * 33}, {"secret_key": "x" * 32}])
def test_invalid_arguments_never_truncate_an_existing_file(tmp_path, kwargs):
    path = tmp_path / "precious.enc"
    with naclfile.open(str(path), "wb", secret_key=KEY) as f:
        f.write(b"precious")
    before = path.read_bytes()
    options = dict({"secret_key": KEY}, **kwargs)
    with pytest.raises((ValueError, TypeError, UnsupportedVersionError)):
        NaclFile(str(path), "wb", **options)
    assert path.read_bytes() == before


@pytest.mark.filterwarnings("ignore::ResourceWarning")
@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_file_dropped_without_close_is_sealed_or_reported_truncated_never_misread(tmp_path):
    """NACL-6-05: what happens to a writer which is dropped without close() is not deterministic.

    The file, its io.BufferedWriter and its raw stream refer to each other, so the garbage
    collector finalizes them in no fixed order (2 % of the files without coverage and 17 % with
    it, measured on this package). When the file goes first it is sealed. Otherwise
    EncryptFile.close() returns at once: nothing is flushed, no end marker is written and the
    file stays open. A reader then reports the file as truncated. Both are acceptable here; what
    must never happen is reading something else than what was written. Use a with block or close().
    """
    sealed = truncated = 0
    for index in range(20):
        path = str(tmp_path / f"dropped{index}.enc")
        f = naclfile.open(path, "wb", secret_key=KEY)
        f.write(b"never closed explicitly")
        del f
        gc.collect()
        try:
            with naclfile.open(path, "rb", secret_key=KEY) as f:
                assert f.read() == b"never closed explicitly"
        except TruncatedError:
            truncated += 1
        else:
            sealed += 1
    assert sealed + truncated == 20


def test_exception_in_with_block_leaves_a_file_reported_as_truncated(tmp_path):
    path = str(tmp_path / "aborted.enc")
    with pytest.raises(KeyError), naclfile.open(path, "wb", secret_key=KEY) as f:
        f.write(b"partial")
        raise KeyError
    with pytest.raises(TruncatedError), naclfile.open(path, "rb", secret_key=KEY) as f:
        f.read()


def test_forward_seek_in_write_mode_writes_zeros_and_backward_seek_is_refused():
    out = Keep()
    with NaclFile(fileobj=out, mode="wb", secret_key=KEY, chunk_size=16) as f:
        f.write(b"ab")
        assert f.seek(5) == 5
        with pytest.raises(io.UnsupportedOperation):
            f.seek(1)
        with pytest.raises(io.UnsupportedOperation):
            f.seek(0, 2)
    assert decrypt(out.getvalue()) == b"ab\0\0\0"


def test_concurrent_writers_on_one_file_keep_every_record():
    out = Keep()
    f = NaclFile(fileobj=out, mode="wb", secret_key=KEY, chunk_size=50)

    def worker(n):
        for i in range(200):
            f.write(b"T%d-%04d;" % (n, i))

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    f.close()
    records = decrypt(out.getvalue()).split(b";")[:-1]
    assert len(records) == len(set(records)) == 800


# ----------------------------------------------------------------------------------------
# Reader / writer semantics at the limits
# ----------------------------------------------------------------------------------------

class _Model:
    """What a file object should do: positions are clamped to [0, len] like gzip."""

    def __init__(self, data):
        self.data, self.pos = data, 0

    def read(self, size=-1):
        end = len(self.data) if size < 0 else min(len(self.data), self.pos + size)
        out, self.pos = self.data[self.pos:end], end
        return out

    def seek(self, offset, whence=0):
        target = offset if whence == 0 else (self.pos + offset if whence == 1 else len(self.data) + offset)
        self.pos = min(max(target, 0), len(self.data))
        return self.pos

    def readline(self):
        index = self.data.find(b"\n", self.pos)
        end = len(self.data) if index < 0 else index + 1
        out, self.pos = self.data[self.pos:end], end
        return out


def test_random_reads_and_seeks_match_a_reference_model(fast_cryptor):
    rnd = random.Random(2026)
    for _ in range(80):
        size = rnd.choice([0, 1, 2, 31, 32, 33, 100, 1000])
        chunk_size = rnd.choice([1, 2, 3, 7, 16, 100, 4096])
        data = bytes(rnd.choice(b"ab\n") for _ in range(size))
        model = _Model(data)
        with NaclFile(fileobj=io.BytesIO(encrypt(data, chunk_size=chunk_size)), mode="rb", secret_key=KEY) as f:
            for _ in range(40):
                op = rnd.choice(["read", "seek_set", "seek_cur", "seek_end", "tell", "readline"])
                if op == "read":
                    k = rnd.choice([-1, 0, 1, 5, 64, 70000])
                    assert f.read(k) == model.read(k)
                elif op == "seek_set":
                    k = rnd.randrange(0, size + 6)
                    assert f.seek(k) == model.seek(k)
                elif op == "seek_cur":
                    k = rnd.randrange(-size - 3, size + 3)
                    assert f.seek(k, 1) == model.seek(k, 1)
                elif op == "seek_end":
                    k = -rnd.randrange(0, size + 3)
                    assert f.seek(k, 2) == model.seek(k, 2)
                elif op == "tell":
                    assert f.tell() == model.pos
                else:
                    assert f.readline() == model.readline()


@pytest.mark.parametrize("chunk_size", [1, 2, 3, 4, 5, 7, 11])
def test_text_mode_with_multibyte_characters_split_across_chunks(tmp_path, chunk_size):
    text = "é€😀" * 50 + "\r\n" + "x" * 7
    path = str(tmp_path / "t.enc")
    with naclfile.open(path, "wt", secret_key=KEY, encoding="utf-8", chunk_size=chunk_size, newline="") as f:
        f.write(text)
    with naclfile.open(path, "rt", secret_key=KEY, encoding="utf-8", newline="") as f:
        assert f.read() == text


def _peaks_of_small_reads(tmp_path, megabytes, read_size, attempts=3):
    """The peak of the memory traced while a file is read by blocks of ``read_size``, ``attempts`` times.

    tracemalloc counts what *every* thread of the process allocates: a test runner which sends its
    reports (``xdist``) or a tracer can add a spike of a couple of MiB to one measurement. A real
    leak shows in every attempt, a spike in one: the tests use the smallest peak.
    """
    path = str(tmp_path / "stream.enc")
    block = os.urandom(1 << 20)
    with naclfile.open(path, "wb", secret_key=KEY) as f:
        for _ in range(megabytes):
            f.write(block)
    peaks = []
    for _ in range(attempts):
        gc.collect()
        tracemalloc.start()
        try:
            total = 0
            with naclfile.open(path, "rb", secret_key=KEY) as f:
                while True:
                    piece = f.read(read_size)
                    if not piece:
                        break
                    total += len(piece)
            peaks.append(tracemalloc.get_traced_memory()[1])
        finally:
            tracemalloc.stop()
        assert total == megabytes << 20
    return peaks


@pytest.mark.parametrize("read_size", [100, 8888, 65536])
def test_reading_with_small_blocks_does_not_buffer_the_file(tmp_path, read_size):
    """cofferfile 2.0.2 (cofferfile 2.0.0 and 2.0.1 pulled 64 KiB of ciphertext at every read():
    memory proportional to the file and a quadratic time: 32 MiB with read(8888) took 8.7 s and
    84 MiB). The reads of the README example must not grow with the file.

    Measured on a 4 MiB file: 0.5 MiB (0.9 at most) with 2.0.2, with or without coverage; 6.3 to
    10.7 MiB with 2.0.1. The limit is half the file (8 MiB here), far from both.
    """
    megabytes = 8
    peaks = _peaks_of_small_reads(tmp_path, megabytes, read_size)
    assert min(peaks) < (megabytes << 20) // 2, [round(peak / 2 ** 20, 2) for peak in peaks]


def test_seek_text_mode_and_readlines_do_not_buffer_the_file(tmp_path):
    path = str(tmp_path / "lines.enc")
    line = "lorem ipsum dolor sit amet\n"
    with naclfile.open(path, "wt", secret_key=KEY, encoding="ascii") as f:
        for _ in range((12 << 20) // len(line)):
            f.write(line)
    gc.collect()
    tracemalloc.start()
    try:
        with naclfile.open(path, "rt", secret_key=KEY, encoding="ascii") as f:
            assert sum(1 for _ in f) == (12 << 20) // len(line)
        with naclfile.open(path, "rb", secret_key=KEY) as f:
            end = f.seek(0, 2)
            assert f.seek(1 << 20) == 1 << 20 and f.tell() == 1 << 20      # backward: decrypt again
            assert f.seek(end - 10) == end - 10 and len(f.read()) == 10      # forward by blocks
            assert f.seek(end + 100) == end and f.read() == b""              # clamped at the end
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 4 << 20


def test_the_engine_is_at_least_2_0_2():
    """Below it: quadratic reads by small blocks, unvalidated permissions, malleable header words
    (cofferfile 2.0.0 and 2.0.1). Fails when the installed engine is older than what
    pyproject.toml should require."""
    from importlib.metadata import PackageNotFoundError, version
    try:
        installed = version("cofferfile")
    except PackageNotFoundError:
        pytest.skip("cofferfile is not installed as a distribution")
    assert tuple(int(part) for part in installed.split(".")[:3]) >= (2, 0, 2), installed


def test_the_class_docstring_no_longer_talks_about_fernet_or_gzip():
    """NaclFile was copied from FernetFile, which copied GzipFile (report v5.0, U-1)."""
    for doc in (NaclFile.__init__.__doc__, naclfile.open.__doc__, NaclFile.__doc__):
        assert doc
        assert "fernet" not in doc.lower() and "gzip" not in doc.lower()
    assert "secret_key" in NaclFile.__init__.__doc__


# ----------------------------------------------------------------------------------------
# zstd and tar layers
# ----------------------------------------------------------------------------------------

def test_zstd_decoder_window_limit_bounds_the_memory_of_a_hostile_frame(tmp_path):
    """Mitigation of decompression bombs for a key holder: DParameter.windowLogMax."""
    pyzstd = pytest.importorskip("pyzstd")
    import naclfile.zstd
    path = str(tmp_path / "w.zst.enc")
    payload = os.urandom(1 << 16) * 64                      # 4 MiB, repeats at distance 64 KiB
    with naclfile.zstd.open(path, "wb", secret_key=KEY,
            level_or_option={pyzstd.CParameter.windowLog: 23, pyzstd.CParameter.compressionLevel: 3}) as f:
        f.write(payload)
    with naclfile.zstd.open(path, "rb", secret_key=KEY,
            level_or_option={pyzstd.DParameter.windowLogMax: 23}) as f:
        assert f.read() == payload
    too_small = {pyzstd.DParameter.windowLogMax: 10}
    with pytest.raises(pyzstd.ZstdError), naclfile.zstd.open(path, "rb", secret_key=KEY,
            level_or_option=too_small) as f:
        f.read()


HOSTILE_MEMBERS = {
    "dot-dot": lambda: ("../escape.txt", tarfile.REGTYPE, ""),
    "deep dot-dot": lambda: ("a/../../escape.txt", tarfile.REGTYPE, ""),
    "symlink outside": lambda: ("lnk", tarfile.SYMTYPE, "../../outside"),
    "absolute symlink": lambda: ("lnk", tarfile.SYMTYPE, "/etc"),
    "absolute hardlink": lambda: ("hl", tarfile.LNKTYPE, "/etc/passwd"),
    "character device": lambda: ("dev", tarfile.CHRTYPE, ""),
    "fifo": lambda: ("fifo", tarfile.FIFOTYPE, ""),
}


@pytest.mark.parametrize("label", sorted(HOSTILE_MEMBERS))
def test_tar_hostile_members_are_refused_and_nothing_is_written_outside(tmp_path, label):
    import naclfile.tar
    name, kind, link = HOSTILE_MEMBERS[label]()
    info = tarfile.TarInfo(name)
    info.type, info.linkname = kind, link
    path = str(tmp_path / "hostile.tar.enc")
    with naclfile.tar.open(path, "w", secret_key=KEY) as t:
        t.addfile(info)
    destination = tmp_path / "dest"
    destination.mkdir()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UnpatchedTarfileWarning)
        with pytest.raises((tarfile.TarError, UnsafeExtractionError)), \
                naclfile.tar.open(path, "r", secret_key=KEY) as t:
            t.extractall(str(destination))
    assert sorted(p.name for p in tmp_path.iterdir()) == ["dest", "hostile.tar.enc"]
    assert list(destination.iterdir()) == []


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_tar_extraction_clears_set_id_bits_and_ignores_the_modes_of_directories(tmp_path):
    """tarfile's 'data' filter masks a file mode with 0o755 and *ignores* the mode of a directory:
    it is created with 0o777 minus the umask of the process, whatever the archive says (so the
    result depends on the umask: 0o775 with 002, 0o755 with 022). The test fixes the umask."""
    import naclfile.tar
    path = str(tmp_path / "bits.tar.enc")
    with naclfile.tar.open(path, "w", secret_key=KEY) as t:
        suid = tarfile.TarInfo("suid")
        suid.mode = 0o4777
        t.addfile(suid)
        for name, mode in (("wwdir", 0o777), ("privdir", 0o700)):
            directory = tarfile.TarInfo(name)
            directory.type, directory.mode = tarfile.DIRTYPE, mode
            t.addfile(directory)
    destination = tmp_path / "dest"
    destination.mkdir()
    previous = os.umask(0o022)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UnpatchedTarfileWarning)
            with naclfile.tar.open(path, "r", secret_key=KEY) as t:
                t.extractall(str(destination))
    finally:
        os.umask(previous)
    assert mode_of(destination / "suid") == 0o755            # set-id and group/other write cleared
    assert mode_of(destination / "wwdir") == 0o755           # archive says 0o777: ignored
    assert mode_of(destination / "privdir") == 0o755         # archive says 0o700: ignored too
