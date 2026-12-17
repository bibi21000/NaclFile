"""Boundary tests added by the second security audit (report v2.0, 2026-12-12,
Claude Sonnet 5.5 -- see AUDITS.md). They complement ``test_audit_edges.py``
(report v1.0) and are specific to NaclFile.

* plain tests pin a limit of the public API at (or just past) its boundary;
* ``*_characterization`` tests document the CURRENT behaviour of a point flagged
  by the audit: update them if it is hardened;
* ``xfail(strict=True)`` tests assert the DESIRED behaviour of a finding that is
  still open (id ``v2-X-n`` in AUDITS.md): they XPASS -- and, being strict, fail the
  run -- once the finding is fixed, which tells you to remove the marker.
"""
import gc
import io
import os
import random
import unicodedata

import pytest
from cofferfile import (
    META_SIZE,
    META_STRUCT,
    AuthenticationError,
    CofferError,
    IntegrityError,
    LegacyFormatError,
    TruncatedError,
    UnsupportedVersionError,
)

import naclfile
import naclfile.tar
import naclfile.zstd
from naclfile import NaclFile, NaclCryptor

CS = 64
PAYLOAD = bytes(range(200))
FAST = {"ops": 3, "mem": 8192, "allow_weak": True}   # cheapest accepted KDF cost: the production profiles are slow by design
KEY = os.urandom(32)


class Keep(io.BytesIO):
    """BytesIO that survives the close() of the encrypted file."""

    def close(self):
        pass


def enc(data=PAYLOAD, chunk_size=CS, key=None, **kw):
    buf = Keep()
    with NaclFile(fileobj=buf, mode="wb", chunk_size=chunk_size, secret_key=key or KEY, **kw) as f:
        f.write(data)
    return buf.getvalue()


def dec(blob, key=None, **kw):
    with NaclFile(fileobj=Keep(blob), mode="rb", secret_key=key or KEY, **kw) as f:
        return f.read()


def chunks(blob):
    pos, out = 0, []
    while pos < len(blob):
        out.append(blob[pos:pos + META_SIZE + META_STRUCT.unpack_from(blob, pos)[0]])
        pos += len(out[-1])
    return out


def rewrite_headers(blob, fmt, suite):
    out = []
    for c in chunks(blob):
        words = list(META_STRUCT.unpack_from(c))
        words[1], words[2] = fmt, suite
        out.append(META_STRUCT.pack(*words) + c[META_SIZE:])
    return b"".join(out)


def zone(blob, offset):
    pos = 0
    for c in chunks(blob):
        if pos <= offset < pos + len(c):
            rel = offset - pos
            if rel < 12:
                return "header", 0
            if rel < META_SIZE:
                return "reserved", 0
            return "payload", pos + len(c) - offset
        pos += len(c)
    raise AssertionError(offset)


# ------------------------------------------------------------------ chunking

@pytest.mark.parametrize("length", [0, 1, CS - 1, CS, CS + 1, 2 * CS, 2 * CS + 1])
def test_chunk_count_and_round_trip_around_chunk_size_multiples(length):
    data = bytes(random.Random(length).randrange(256) for _ in range(length))
    blob = enc(data)
    assert len(chunks(blob)) == -(-length // CS) + 1  # data chunks + ONE end marker
    assert dec(blob) == data


def test_truncation_at_every_offset_is_detected():
    blob = enc()
    for cut in range(len(blob)):
        with pytest.raises(TruncatedError):
            dec(blob[:cut])


@pytest.mark.parametrize("extra, error", [(1, TruncatedError), (META_SIZE - 1, TruncatedError),
    (META_SIZE, CofferError), (META_SIZE + 1, CofferError)])
def test_trailing_garbage_boundaries(extra, error):
    with pytest.raises(error):
        dec(enc() + b"\0" * extra)


def test_two_bit_flips_per_byte_never_change_the_plaintext():
    """Only the unauthenticated zones accept a flip, and then the data is unchanged:
    the reserved header words (F-4)."""
    payload = PAYLOAD[:100]
    blob = enc(payload, chunk_size=40)
    for offset in range(len(blob)):
        for bit in (offset % 8, (offset * 3 + 1) % 8):
            mutated = bytearray(blob)
            mutated[offset] ^= 1 << bit
            try:
                data = dec(bytes(mutated))
            except Exception:  # noqa: BLE001
                continue
            assert data == payload, f"plaintext changed (offset {offset}, bit {bit})"
            where, from_end = zone(blob, offset)
            assert where == "reserved" or False, (offset, where, from_end)


def test_a_single_chunk_cannot_be_dropped_swapped_or_replayed():
    c = chunks(enc())
    for forged in (c[:2] + c[1:], [c[1], c[0]] + c[2:], c[:1] + c[2:], c[:-1]):
        with pytest.raises(CofferError):
            dec(b"".join(forged))


def test_whole_streams_can_be_spliced_and_reordered_characterization():
    """v2-C-4 (engine, Low): each stream only proves itself, so streams of other
    files written with the same key can be inserted, and streams reordered."""
    a, b = enc(b"A" * 100), enc(b"B" * 100)
    assert dec(a + b) == b"A" * 100 + b"B" * 100
    assert dec(b + a) == b"B" * 100 + b"A" * 100


def test_reader_returning_one_byte_per_read():
    class Dribble(Keep):
        def read(self, size=-1):
            return super().read(1)

    with NaclFile(fileobj=Dribble(enc()), mode="rb", secret_key=KEY) as f:
        assert f.read() == PAYLOAD


# ----------------------------------------------- downgrade of the chunk header

@pytest.mark.parametrize("fmt, suite", [(0, 1), (1, 0), (0, 0)])
def test_downgrade_refused_with_allow_legacy_false(fmt, suite):
    with pytest.raises((LegacyFormatError, IntegrityError)):
        dec(rewrite_headers(enc(), fmt, suite), allow_legacy=False)


@pytest.mark.parametrize("fmt, suite", [(0, 1), (1, 0)])
def test_partial_downgrade_is_refused_by_default(fmt, suite):
    with pytest.raises(CofferError):
        dec(rewrite_headers(enc(), fmt, suite))


def test_downgrade_00_must_be_refused_by_default():
    """FINDING v2-C-1 (engine, FIXED, refines F-3): the header is bound by a COPY in the
    plaintext, which the suite-0 path used not to check. Rewriting both header words to 0
    made every chunk a 'legacy' chunk. Expected, and now true: refused."""
    with pytest.raises(CofferError):
        dec(rewrite_headers(enc(), 0, 0))


def test_forged_removal_after_downgrade_must_not_be_accepted():
    """v2-C-1 (FIXED), impact version: drop a data chunk and the end marker."""
    c = chunks(rewrite_headers(enc(), 0, 0))
    with pytest.raises(CofferError):
        dec(b"".join(c[:1] + c[2:-1]))  # no chunk 1, no end marker


# ---------------------------------------------------------------- the key

def test_a_bad_key_never_truncates_an_existing_file(tmp_path):
    path = tmp_path / "precious.enc"
    path.write_bytes(b"PRECIOUS")
    for bad in [os.urandom(31), os.urandom(33), "0" * 32, 12345]:
        with pytest.raises(Exception):  # noqa: B017 - the type depends on the backend
            NaclFile(str(path), "wb", secret_key=bad)
        assert path.read_bytes() == b"PRECIOUS"


def test_missing_key_is_refused():
    with pytest.raises(ValueError):
        NaclFile(fileobj=Keep(), mode="wb")


def test_wrong_key_is_an_authentication_error():
    with pytest.raises(AuthenticationError):
        dec(enc(), key=os.urandom(32))


def test_key_material_is_not_in_repr_or_errors():
    secret = KEY.hex()
    f = NaclFile(fileobj=Keep(), mode="wb", secret_key=KEY)
    assert secret not in repr(f) + str(vars(f))
    f.close()
    with pytest.raises(Exception) as info:  # noqa: B017
        NaclFile(fileobj=Keep(), mode="wb", secret_key=os.urandom(31))
    assert secret not in repr(info.value) + str(info.value)


def test_a_mutable_key_is_refused_so_it_cannot_alias():
    """Regression guard (v2-A-1 is AesFile only): SecretBox takes bytes only."""
    with pytest.raises((TypeError, ValueError)):
        NaclFile(fileobj=Keep(), mode="wb", secret_key=bytearray(KEY))


# --------------------------------------------------------------- derive()

def test_derive_is_deterministic_and_the_key_is_usable():
    salt = os.urandom(NaclCryptor.kdf_params()["salt_len"])
    s1, k1 = NaclCryptor.derive("pw", salt=salt, **FAST)
    s2, k2 = NaclCryptor.derive("pw", salt=salt, **FAST)
    assert s1 == s2 == salt and k1 == k2
    assert NaclCryptor.derive("pw2", salt=salt, **FAST)[1] != k1
    assert dec(enc(key=k1), key=k1) == PAYLOAD


@pytest.mark.parametrize("profile", NaclCryptor.KDF_PROFILES.numbers)
def test_salt_length_boundary_for_every_profile(profile):
    n = NaclCryptor.kdf_params(profile)["salt_len"]
    with pytest.raises((ValueError, TypeError)):
        NaclCryptor.derive("pw", salt=os.urandom(n - 1), profile=profile, **FAST)
    salt, _ = NaclCryptor.derive("pw", salt=os.urandom(n), profile=profile, **FAST)
    assert len(salt) == n


def test_unknown_profile_is_refused():
    for bad in (0, max(NaclCryptor.KDF_PROFILES.numbers) + 1, -1, "1", 1.5):
        with pytest.raises(UnsupportedVersionError):
            NaclCryptor.derive("pw", profile=bad, **FAST)


def test_password_types_and_emptiness():
    salt = os.urandom(NaclCryptor.kdf_params()["salt_len"])
    keys = {NaclCryptor.derive(p, salt=salt, **FAST)[1] for p in ("pw", b"pw", bytearray(b"pw"), memoryview(b"pw"))}
    assert len(keys) == 1
    for bad in ("", b"", bytearray()):
        with pytest.raises(ValueError):
            NaclCryptor.derive(bad, salt=salt, **FAST)
    for bad in (None, 1234, 1.5, ["pw"]):
        with pytest.raises(TypeError):
            NaclCryptor.derive(bad, salt=salt, **FAST)


def test_unicode_normalization_boundary():
    """Same text, two spellings of 'e acute': two keys unless normalize= is given."""
    salt = os.urandom(NaclCryptor.kdf_params()["salt_len"])
    nfc, nfd = "caf\u00e9", unicodedata.normalize("NFD", "caf\u00e9")
    assert nfc != nfd
    assert NaclCryptor.derive(nfc, salt=salt, **FAST)[1] != NaclCryptor.derive(nfd, salt=salt, **FAST)[1]
    assert (NaclCryptor.derive(nfc, salt=salt, normalize="NFC", **FAST)[1]
            == NaclCryptor.derive(nfd, salt=salt, normalize="NFC", **FAST)[1])
    with pytest.raises(ValueError):
        NaclCryptor.derive(nfc, salt=salt, normalize="NFX", **FAST)


def test_default_kdf_profile_meets_the_owasp_minimum():
    """Regression guard on the DEFAULT profile (frozen old profiles may be lower)."""
    p = NaclCryptor.kdf_params()
    assert p["algo"] == "argon2id" and p["mem"] >= 19 * 1024 * 1024 and p["ops"] >= 2


# ------------------------------------------------- zstd and tar layers

def test_zstd_layer_empty_exact_and_truncated():
    for data in (b"", b"x", os.urandom(CS), os.urandom(CS + 1)):
        buf = Keep()
        with naclfile.zstd.open(buf, "wb", secret_key=KEY, chunk_size=CS) as f:
            f.write(data)
        with naclfile.zstd.open(Keep(buf.getvalue()), "rb", secret_key=KEY) as f:
            assert f.read() == data
    blob = buf.getvalue()
    for cut in range(0, len(blob), 7):
        with pytest.raises((CofferError, EOFError)):
            with naclfile.zstd.open(Keep(blob[:cut]), "rb", secret_key=KEY) as f:
                f.read()


@pytest.mark.parametrize("size", [0, 1, CS - 1, CS, CS + 1, 3 * CS])
def test_tar_layer_member_sizes_around_chunk_size(tmp_path, size):
    import tarfile
    data = os.urandom(size)
    src = tmp_path / "member.bin"
    src.write_bytes(data)
    arc = str(tmp_path / "a.tar.enc")
    with naclfile.tar.open(arc, "w", secret_key=KEY, chunk_size=CS) as t:
        t.add(str(src), arcname="member.bin")
    with naclfile.tar.open(arc, "r", secret_key=KEY) as t:
        assert t.extractfile(t.getmember("member.bin")).read() == data
    blob = open(arc, "rb").read()
    with pytest.raises((CofferError, EOFError, tarfile.TarError)):
        with naclfile.tar.open(Keep(blob[:-1]), "r", secret_key=KEY) as t:
            t.extractfile(t.getmember("member.bin")).read()


def test_tar_layer_empty_archive_round_trips(tmp_path):
    arc = str(tmp_path / "empty.tar.enc")
    with naclfile.tar.open(arc, "w", secret_key=KEY):
        pass
    with naclfile.tar.open(arc, "r", secret_key=KEY) as t:
        assert t.getmembers() == []


def test_tar_extraction_refuses_path_traversal(tmp_path):
    import tarfile
    arc = str(tmp_path / "evil.tar.enc")
    with naclfile.tar.open(arc, "w", secret_key=KEY) as t:
        info = tarfile.TarInfo("../escaped.txt")
        info.size = 3
        t.addfile(info, io.BytesIO(b"bad"))
    out = tmp_path / "out"
    out.mkdir()
    with naclfile.tar.open(arc, "r", secret_key=KEY) as t:
        with pytest.raises((tarfile.TarError, CofferError)):
            t.extractall(str(out))
    assert not (tmp_path / "escaped.txt").exists()


# --------------------------------------------- reachability of the DoS cap

def test_max_chunk_size_must_be_reachable_from_the_public_class():
    with NaclFile(fileobj=Keep(enc()), mode="rb", secret_key=KEY, max_chunk_size=1024) as f:
        assert f.read() == PAYLOAD


def test_hostile_chunk_larger_than_the_cap_is_refused_before_buffering():
    from cofferfile import EncryptFile
    header = META_STRUCT.pack(4096, 1, 1, 0, 0, 0, 0, 0)
    with EncryptFile(None, "rb", fileobj=Keep(header), cryptor="nacl", max_chunk_size=1024, secret_key=KEY) as f:
        with pytest.raises(ValueError, match="too large"):
            f.read()


# ------------------------------------------------------------ NaCl specifics

@pytest.mark.parametrize("length", [0, 1, 31, 33, 64])
def test_key_must_be_exactly_32_bytes(length):
    with pytest.raises(ValueError):
        NaclCryptor(secret_key=os.urandom(length))


def test_derive_rejects_salts_that_are_not_exactly_16_bytes():
    for n in (0, 15, 17, 32):
        with pytest.raises(ValueError):
            NaclCryptor.derive("pw", salt=os.urandom(n), **FAST)


def test_derive_salt_types_match_the_engine_contract():
    """NACL-4-05 (FIXED): mutable bytes-like salts are normalized to bytes."""
    for salt in (bytearray(16), memoryview(bytes(16))):
        normalized, key = NaclCryptor.derive("pw", salt=salt, **FAST)
        assert normalized == bytes(16)
        assert isinstance(normalized, bytes)
        assert len(key) == 32
    with pytest.raises(TypeError):
        NaclCryptor.derive("pw", salt="x" * 16, **FAST)


def test_derive_key_len_must_be_32():
    """NACL-4-01 (FIXED): only SecretBox's 32-byte key length is supported."""
    _salt, key = NaclCryptor.derive("pw", key_len=32, **FAST)
    assert len(key) == 32
    for key_len in (16, 31, 33, 64):
        with pytest.raises(ValueError, match="key_len"):
            NaclCryptor.derive("pw", key_len=key_len, **FAST)


def test_derive_cost_floor_is_the_weakest_frozen_profile():
    """FINDING v2-C-3 (FIXED): libsodium's own floor was the only one (argon2id: 8 KiB,
    1 pass). ``ops`` and ``mem`` are now floored at the weakest frozen profile
    (3 passes, 256 MiB); ``allow_weak=True`` lifts it on purpose."""
    assert NaclCryptor.kdf_floors() == {"ops": 3, "mem": 268435456}
    with pytest.raises(ValueError, match="ops=1 "):
        NaclCryptor.derive("pw", algo="argon2id", ops=1, mem=8192)
    with pytest.raises(ValueError, match="mem=8192 "):
        NaclCryptor.derive("pw", algo="argon2id", ops=3, mem=8192)
    with pytest.raises(ValueError, match="allow_weak"):
        NaclCryptor.derive("pw", ops=2, mem=268435456)
    NaclCryptor._check_kdf_floors(ops=3, mem=268435456)                # at the floor: accepted
    assert NaclCryptor.derive("pw", algo="argon2id", ops=1, mem=8192, allow_weak=True)[1]
    with pytest.raises(ValueError):                  # allow_weak does not turn off libsodium
        NaclCryptor.derive("pw", algo="argon2id", ops=1, mem=8191, allow_weak=True)


def test_unknown_algo_is_refused():
    with pytest.raises(ValueError):
        NaclCryptor.derive("pw", algo="scrypt", **FAST)


def test_nonces_are_fresh_for_every_chunk():
    """The 24-byte SecretBox nonce leads the payload (after the suite-1 header copy
    it authenticates): never repeated within a file."""
    nonces = [c[META_SIZE:META_SIZE + 24] for c in chunks(enc(os.urandom(CS * 20)))]
    assert len(set(nonces)) == len(nonces)

