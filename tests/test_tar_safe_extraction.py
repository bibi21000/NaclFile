import io
import tarfile

import cofferfile
import naclfile.tar
import pytest
from cofferfile import (
    SafeExtractionMixin,
    UnsafeExtractionError,
    _make_safe_extraction_mixin,
)

KEY = b"k" * 32


def test_tar_uses_the_safe_extraction_mixin():
    """The safe default now lives in cofferfile.SafeExtractionMixin (inherited)."""
    assert issubclass(naclfile.tar.TarFile, SafeExtractionMixin)
    if cofferfile.SAFE_EXTRACTION_FILTER is not None:
        assert naclfile.tar.TarFile.extraction_filter is cofferfile.SAFE_EXTRACTION_FILTER


def test_tar_without_safe_filter_refuses_to_extract(tmp_path):
    """Old Python (no tarfile filter): extraction is refused, not done unsafely.
    The fallback is built by the factory of cofferfile, as on such a Python."""
    path = tmp_path / "a.tar"
    with naclfile.tar.open(path, "w", secret_key=KEY) as t:
        info = tarfile.TarInfo("../evil.txt")
        info.size = 3
        t.addfile(info, io.BytesIO(b"pwn"))

    class OldPythonTar(_make_safe_extraction_mixin(None), naclfile.tar.TarFile):
        pass

    out = tmp_path / "out"
    out.mkdir()
    with OldPythonTar(str(path), "r", secret_key=KEY) as t, \
            pytest.raises(UnsafeExtractionError):
        t.extractall(out)
    assert not (tmp_path / "evil.txt").exists()
    assert list(out.iterdir()) == []
