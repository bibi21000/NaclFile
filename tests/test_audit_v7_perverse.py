"""Perverse boundary tests of the audit v7.0 (Claude Sonnet 5.6, 2026-12-28).

The centre piece is an *interruption sweep*: a write is replayed once for every line of
Python it executes (naclfile, cofferfile, pyzstd, tarfile), raising a ``BaseException``
on that line, as a signal handler, Ctrl-C or ``MemoryError`` would. After each replay the
destination of an ``atomic=True`` write must hold the old content or the new one.

Conventions (as in the audit v6.0)
* plain tests pin a guarantee;
* ``known_risk`` tests characterize a behaviour reported as a risk;
* ``xfail(strict=True)`` tests state the desired behaviour of an OPEN finding: remove the
  marker when the finding is fixed (``naclfile-2.1.0-v7-fixes.patch`` does it).

Run only these tests: ``pytest tests/test_audit_v7_perverse.py --no-cov``.
"""
import gc
import io
import os
import struct
import sys
import tarfile
import threading
from importlib.metadata import version

import cofferfile
import pytest
import pyzstd
from cofferfile.errors import CofferError, IntegrityError

import naclfile
import naclfile.tar
import naclfile.zstd
from naclfile import NaclCryptor, NaclFile

KEY = bytes(range(32))
ENGINE = tuple(int(part) for part in version("cofferfile").split(".")[:2])
OLD = b"OLD-" * 30
NEW = b"NEW-" * 30
LAYERS = {"plain": naclfile, "zstd": naclfile.zstd}


class Boom(BaseException):
    """Stands for KeyboardInterrupt, SystemExit from a signal handler, a timeout..."""


class Keep(io.BytesIO):
    def close(self):
        pass


def _open(layer, mode, target, **options):
    """``layer`` is plain, zstd or tar, with ``-text`` for text mode."""
    if layer == "tar":
        return naclfile.tar.open(target, mode, secret_key=KEY, **options)
    name, _, text = layer.partition("-")
    return LAYERS[name].open(target, mode + ("t" if text else "b"), secret_key=KEY, **options)


def _put(layer, stream, data):
    if layer == "tar":
        info = tarfile.TarInfo("member")
        info.size = len(data)
        stream.addfile(info, io.BytesIO(data))
    else:
        stream.write(data.decode() if layer.endswith("text") else data)


def _get(layer, target):
    """The content, or the name of the error the reader raises."""
    try:
        with _open(layer, "r", target) as stream:
            if layer == "tar":
                return b"".join(stream.extractfile(member).read() for member in stream)
            data = stream.read()
            return data.encode() if isinstance(data, str) else data
    except Exception as exc:   # noqa: BLE001 - reported to the assertion
        return type(exc).__name__


# ----------------------------------------------------------------------------------------
# The interruption sweep
# ----------------------------------------------------------------------------------------

def _traced_roots():
    roots = [os.path.dirname(module.__file__) for module in (naclfile, cofferfile, pyzstd)]
    roots.append(tarfile.__file__)
    backports = sys.modules.get("backports.zstd")
    if backports is not None:
        roots.append(os.path.dirname(backports.__file__))
    return tuple(roots)


def _in_destructor(frame):
    # An exception raised in __del__ is swallowed by Python: nothing to observe there
    while frame is not None:
        if frame.f_code.co_name == "__del__":
            return True
        frame = frame.f_back
    return False


def _run_interrupted(function, at):
    """Run ``function`` in a thread, raising Boom on the ``at``-th traced line.

    Return where it was raised, or None if the function has less than ``at`` lines. A
    separate thread keeps the tracer away from the one of coverage."""
    roots = _traced_roots()
    state = {"lines": 0, "where": None}

    def local(frame, event, arg):
        if event == "line":
            state["lines"] += 1
            if state["lines"] == at:
                code = frame.f_code
                state["where"] = (f"{os.path.basename(code.co_filename)}:"
                    f"{frame.f_lineno} in {code.co_name}")
                raise Boom
        return local

    def tracer(frame, event, arg):
        if frame.f_code.co_filename.startswith(roots) and not _in_destructor(frame):
            return local
        return None

    def body():
        sys.settrace(tracer)
        try:
            function()
        except BaseException:  # noqa: BLE001, S110 - the injected one, or its consequence
            pass
        finally:
            sys.settrace(None)

    thread = threading.Thread(target=body)
    thread.start()
    thread.join()
    return state["where"]


def _engine_xfail(reason, condition=True):
    return pytest.mark.xfail(condition, strict=True, reason=reason)


@pytest.mark.filterwarnings("ignore::ResourceWarning")
@pytest.mark.parametrize("layer", [
    pytest.param("plain", marks=_engine_xfail(
        "NACL-7-02: cofferfile 2.0.x commits partial data", ENGINE < (2, 1))),
    pytest.param("plain-text", marks=_engine_xfail("NACL-7-03 (engine, text mode)")),
    "zstd",
    pytest.param("zstd-text", marks=_engine_xfail("NACL-7-03 (engine, text mode)")),
    "tar",
])
def test_interrupting_an_atomic_write_on_any_line_leaves_old_or_new(tmp_path, layer):
    path = tmp_path / "file"
    with _open(layer, "w", path) as stream:
        _put(layer, stream, OLD)
    previous = path.read_bytes()

    def write():
        with _open(layer, "w", path, atomic=True, chunk_size=64) as stream:
            _put(layer, stream, NEW)

    broken, point = [], 0
    while True:
        point += 1
        path.write_bytes(previous)
        where = _run_interrupted(write, point)
        gc.collect()
        content = _get(layer, path)
        if content not in (OLD, NEW):
            broken.append((point, where, content[:20]))
        for leftover in tmp_path.iterdir():
            if leftover != path:
                leftover.unlink()
        if where is None:
            break
    assert point > 100, "the tracer did not see the write: the sweep proves nothing"
    assert not broken, f"{len(broken)} of {point - 1} interruption points, first: {broken[:5]}"


# ----------------------------------------------------------------------------------------
# NACL-7-01: the same, as two readable reproductions
# ----------------------------------------------------------------------------------------

def _raise_boom(*args, **kwargs):
    raise Boom


@pytest.mark.parametrize("layer", ["zstd", "tar"])
def test_a_failure_while_the_zstd_frame_is_flushed_keeps_the_previous_file(tmp_path, layer):
    path = tmp_path / "file"
    with _open(layer, "w", path) as stream:
        _put(layer, stream, OLD)
    previous = path.read_bytes()
    stream = _open(layer, "w", path, atomic=True)
    _put(layer, stream, NEW)
    (stream if layer == "zstd" else stream.nacl_file).flush = _raise_boom
    with pytest.raises(Boom):
        stream.close()
    assert path.read_bytes() == previous


def test_a_failure_while_the_tar_trailer_is_written_keeps_the_previous_archive(tmp_path):
    path = tmp_path / "file"
    with _open("tar", "w", path) as stream:
        _put("tar", stream, OLD)
    previous = path.read_bytes()
    stream = _open("tar", "w", path, atomic=True)
    _put("tar", stream, NEW)
    stream.fileobj.write = _raise_boom      # tarfile writes its end blocks here
    with pytest.raises(Boom):
        stream.close()
    assert path.read_bytes() == previous


# ----------------------------------------------------------------------------------------
# Other open findings of the zstd and tar layers
# ----------------------------------------------------------------------------------------

@pytest.mark.filterwarnings("ignore::ResourceWarning")
@pytest.mark.parametrize("mode", ["r", "w"])
def test_an_exception_in_a_tar_with_block_releases_the_file_at_once(tmp_path, mode):
    path = tmp_path / "file"
    with _open("tar", "w", path) as stream:
        _put("tar", stream, OLD)
    options = {"atomic": True} if mode == "w" else {}
    with pytest.raises(Boom), _open("tar", mode, path, **options) as stream:
        raise Boom
    assert stream.nacl_file.closed
    assert [entry.name for entry in tmp_path.iterdir()] == ["file"]


@pytest.mark.parametrize("options", [
    {"format": tarfile.PAX_FORMAT}, {"dereference": True}, {"errorlevel": 2},
    {"pax_headers": {"comment": "x"}}, {"tarinfo": tarfile.TarInfo},
], ids=lambda options: next(iter(options)))
def test_the_tar_layer_accepts_the_options_of_tarfile(options):
    with naclfile.tar.open(Keep(), "w", secret_key=KEY, **options) as stream:
        _put("tar", stream, OLD)


@pytest.mark.parametrize("layer", ["zstd", "tar"])
def test_write_buffer_size_is_accepted_by_every_layer(layer):
    with _open(layer, "w", Keep(), write_buffer_size=1) as stream:
        _put(layer, stream, OLD)


def test_appending_to_a_tar_is_refused_and_leaves_the_archive_untouched(tmp_path):
    path = tmp_path / "file"
    with _open("tar", "w", path) as stream:
        _put("tar", stream, OLD)
    previous = path.read_bytes()
    with pytest.raises(io.UnsupportedOperation):
        _open("tar", "a", path)
    gc.collect()
    assert path.read_bytes() == previous


def test_known_risk_an_atomic_archive_of_its_own_directory_contains_the_temporary_file(tmp_path):
    (tmp_path / "data").write_bytes(OLD)
    path = tmp_path / "archive"
    with _open("tar", "w", path, atomic=True) as stream:
        stream.add(tmp_path, "root")
    with _open("tar", "r", path) as stream:
        assert any(name.startswith("root/.coffer-") for name in stream.getnames())


def test_known_risk_two_concurrent_appenders_destroy_the_readability_of_the_file(tmp_path):
    """No lock is taken: interleaved chunks of two streams are detected, not merged."""
    path = tmp_path / "log"
    with _open("plain", "w", path) as stream:
        stream.write(b"0")
    first, second = _open("plain", "a", path), _open("plain", "a", path)
    for stream in (first, second, first, second):
        stream.write(b"x")
        stream.flush()
    first.close()
    second.close()
    with pytest.raises(IntegrityError), _open("plain", "r", path) as stream:
        stream.read()


def test_known_risk_argon2i_is_accepted_below_its_own_frozen_profile(monkeypatch):
    """The floor is the minimum over all profiles, whatever the algorithm (NACL-7-07)."""
    seen = {}
    monkeypatch.setattr(NaclCryptor._imp_nacl_pwhash_argon2i, "kdf",
        lambda size, password, salt, **costs: seen.update(costs) or bytes(size))
    NaclCryptor.derive("password", bytes(16), algo="argon2i", ops=3, mem=2 ** 28)
    assert seen == {"opslimit": 3, "memlimit": 2 ** 28}


# ----------------------------------------------------------------------------------------
# Guarantees which held: every byte, every bit, the meanest file objects
# ----------------------------------------------------------------------------------------

@pytest.fixture
def fast_cryptor(monkeypatch):
    """Thousands of openings: skip the entry point lookup."""
    monkeypatch.setattr(NaclFile, "cryptor_factory",
        classmethod(lambda cls, name=None: NaclCryptor))


def _blob(layer, data, **options):
    out = Keep()
    with _open(layer, "w", out, **options) as stream:
        _put(layer, stream, data)
    return out.getvalue()


def _outcome(layer, blob):
    try:
        with _open(layer, "r", io.BytesIO(blob), allow_legacy=False) as stream:
            if layer == "tar":
                return b"".join(stream.extractfile(member).read() for member in stream)
            return stream.read()
    except (CofferError, EOFError, ValueError, tarfile.TarError, pyzstd.ZstdError) as exc:
        return exc


@pytest.mark.parametrize("layer", ["zstd", "tar"])
def test_every_truncation_of_a_compressed_file_is_detected(fast_cryptor, layer):
    """tarfile stops at its end blocks: the end of the encrypted stream must still be checked."""
    blob = _blob(layer, OLD * 20, chunk_size=64)
    assert _outcome(layer, blob) == OLD * 20
    accepted = [size for size in range(len(blob))
        if isinstance(_outcome(layer, blob[:size]), bytes)]
    assert accepted == []


@pytest.mark.parametrize("layer", ["zstd", "tar"])
def test_one_flipped_bit_in_any_byte_of_a_compressed_file_is_detected(fast_cryptor, layer):
    blob = _blob(layer, OLD * 20, chunk_size=64)
    accepted = []
    for position in range(len(blob)):
        damaged = bytearray(blob)
        damaged[position] ^= 1 << (position % 8)
        if isinstance(_outcome(layer, bytes(damaged)), bytes):
            accepted.append(position)
    assert accepted == []


@pytest.mark.parametrize("layer", ["plain", "zstd", "tar"])
def test_dropping_only_the_end_marker_is_detected(layer):
    blob = _blob(layer, OLD * 20, chunk_size=64)
    position, last = 0, 0
    while position < len(blob):
        last = position
        position += 32 + struct.unpack_from("<I", blob, position)[0]
    assert isinstance(_outcome(layer, blob[:last]), Exception)


class OneByte(io.RawIOBase):
    """A source and a sink which move one byte per call."""

    def __init__(self, data=b""):
        super().__init__()
        self.data = bytearray(data)
        self.position = 0

    def readable(self):
        return True

    def writable(self):
        return True

    def read(self, size=-1):
        piece = bytes(self.data[self.position:self.position + (1 if size else 0)])
        self.position += len(piece)
        return piece

    def write(self, data):
        self.data += bytes(data[:1])
        return 1


class OneByteSeekable(OneByte):
    """The same, seekable: reading a tar archive needs it (NACL-7-09)."""

    def seekable(self):
        return True

    def seek(self, offset, whence=io.SEEK_SET):
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self.position, io.SEEK_END: len(self.data)}
        self.position = base[whence] + offset
        return self.position

    def tell(self):
        return self.position


@pytest.mark.parametrize("layer", ["plain", "zstd", "tar"])
def test_a_source_and_a_sink_of_one_byte_per_call_lose_nothing(layer):
    sink = OneByte()
    with _open(layer, "w", sink, chunk_size=7) as stream:
        _put(layer, stream, NEW)
    source = OneByteSeekable if layer == "tar" else OneByte
    with _open(layer, "r", source(bytes(sink.data)), allow_legacy=False) as stream:
        if layer == "tar":
            assert [stream.extractfile(member).read() for member in stream] == [NEW]
        else:
            assert stream.read() == NEW


@pytest.mark.parametrize("layer", ["plain", "zstd", "tar"])
def test_known_risk_close_also_closes_the_file_object_of_the_caller(layer):
    """Unlike gzip, bz2, lzma and tarfile (NACL-7-08)."""
    target = io.BytesIO()
    with _open(layer, "w", target) as stream:
        _put(layer, stream, NEW)
    assert target.closed


def test_known_risk_a_tar_archive_can_not_be_read_from_a_pipe():
    """zstd streams can, archives need a seekable source (NACL-7-09)."""
    blob = _blob("tar", NEW)
    with pytest.raises(io.UnsupportedOperation), _open("tar", "r", OneByte(blob)) as stream:
        for member in stream:
            stream.extractfile(member).read()


@pytest.mark.filterwarnings("ignore::ResourceWarning")
@pytest.mark.skipif(ENGINE < (2, 1), reason="cofferfile 2.0.x seals a dropped writer (NACL-6-03)")
@pytest.mark.parametrize("layer", ["plain", "plain-text", "zstd", "zstd-text", "tar"])
def test_a_writer_dropped_without_close_never_replaces_the_file(tmp_path, layer):
    path = tmp_path / "file"
    path.write_bytes(b"previous")
    stream = _open(layer, "w", path, atomic=True)
    _put(layer, stream, NEW)
    del stream
    gc.collect()
    assert path.read_bytes() == b"previous"
    assert [entry.name for entry in tmp_path.iterdir()] == ["file"]
