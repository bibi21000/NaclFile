"""GPT-6 adversarial boundary regression tests for NaclFile."""
import io, os, struct
import pytest
from cofferfile import MAX_CHUNK_SIZE
from naclfile import NaclFile

KEY = os.urandom(32)
class Keep(io.BytesIO):
    def close(self): pass

def test_rejects_chunk_length_one_byte_over_limit_before_payload_read():
    hostile_header = struct.pack("<8I", MAX_CHUNK_SIZE + 1, 1, 1, 0, 0, 0, 0, 0)
    with NaclFile(fileobj=Keep(hostile_header), mode="rb", secret_key=KEY) as f:
        with pytest.raises(ValueError, match="too large"):
            f.read(1)
