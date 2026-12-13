"""Finding v2-C-2: ``max_chunk_size`` (the cap on an *unauthenticated* chunk) is reachable
from ``open()``, from the class and from the ``zstd`` and ``tar`` layers."""
import io
import os
import tarfile

import pytest

import naclfile
import naclfile.tar
import naclfile.zstd

KEY = os.urandom(32)
DATA = os.urandom(300_000)       # incompressible: the chunks stay big after zstd
CHUNK = 200_000


class Keep(io.BytesIO):
    def close(self):
        pass


def _write(layer):
    buf = Keep()
    if layer == "tar":
        with naclfile.tar.open(buf, "w", chunk_size=CHUNK, secret_key=KEY) as tf:
            info = tarfile.TarInfo("a.bin")
            info.size = len(DATA)
            tf.addfile(info, io.BytesIO(DATA))
    else:
        module = naclfile.zstd if layer == "zstd" else naclfile
        with module.open(buf, "wb", chunk_size=CHUNK, secret_key=KEY) as f:
            f.write(DATA)
    return buf.getvalue()


def _read(layer, blob, **options):
    if layer == "tar":
        with naclfile.tar.open(io.BytesIO(blob), "r", secret_key=KEY, **options) as tf:
            return tf.extractfile("a.bin").read()
    module = naclfile.zstd if layer == "zstd" else naclfile
    with module.open(io.BytesIO(blob), "rb", secret_key=KEY, **options) as f:
        return f.read()


@pytest.mark.parametrize("layer", ["plain", "zstd", "tar"])
def test_a_low_cap_refuses_big_chunks(layer):
    blob = _write(layer)
    assert _read(layer, blob) == DATA
    assert _read(layer, blob, max_chunk_size=1024 * 1024) == DATA
    with pytest.raises(ValueError, match="too large"):
        _read(layer, blob, max_chunk_size=1000)


def test_the_class_accepts_it():
    blob = _write("plain")
    with naclfile.NaclFile(fileobj=io.BytesIO(blob), mode="rb", secret_key=KEY, max_chunk_size=1000) as f, \
            pytest.raises(ValueError, match="too large"):
        f.read()


@pytest.mark.parametrize("bad", [0, -1, 1.5, "1", True])
def test_an_invalid_cap_is_refused(bad):
    blob = _write("plain")
    with pytest.raises(ValueError, match="max_chunk_size"):
        naclfile.open(io.BytesIO(blob), "rb", secret_key=KEY, max_chunk_size=bad)
