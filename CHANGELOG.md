# Change Log

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/)
and this project adheres to [Semantic Versioning](http://semver.org/).

## [Unreleased]


## [3.0.1] - 2027/01/02

### Security

- Added security audit report v8.0 to `AUDITS.md` (aligned with cofferfile 3.0 engine fixes v11-C-1, v11-C-2).


## [3.0.0] - 2027/01/01

### Breaking

- Requires Python >= 3.11 and `cofferfile>=3.0.0,<4`: chunk format 2, `allow_legacy=False`, `nofollow`
  when writing, the caller's file object is not closed. Files of 1.x and 2.x stay readable.

### Added

- `context` and `anchor` arguments; tar `'a'` mode.

### Changed

- The zstd and tar layers are those of `cofferfile`.

### Tests and documentation

- The behaviour shared by the cipher packages is tested by `cofferfile_tests`
  (`tests/test_contract.py`), with the golden files of the releases before 1.0, 1.x, 2.0 and 2.1.
- README, UPGRADING and the documented chunk sizes are updated for format 2.
- `open()` accepts `write_buffer_size`, like the constructor.
- Fixed (NACL-7-03, in `cofferfile` 3.0): an interrupted `close()` in text mode no longer seals
  nor commits partial data.


## [2.1.0] - 2026/12/28

First release on PyPI since 2.0.0: it also brings the changes listed under 2.0.1.

### Added

- `tests/test_constructor_failure.py`: a bad `zstd` or `tar` option leaves the existing file alone.
- `tests/test_audit_v7_perverse.py`: an interruption sweep (an exception raised on every line of a write), every truncation and a flipped bit in every byte of `zstd` and `tar` files, one-byte-per-call sources and sinks. Open findings are `xfail(strict=True)`.
- `AUDITS.md`: report v7.0.

### Changed

- **Requires `cofferfile` 2.1.0 or later** (NACL-7-02). With it: a writer dropped without `close()` is aborted with a `ResourceWarning`; after a failed write the file is not sealed and `close()` raises `OSError`; `allow_legacy`, `allow_weak` and `unsafe` must be `bool` (`TypeError`); the `UnpatchedTarfileWarning` thresholds are raised to Python 3.10.22, 3.11.17, 3.12.15, 3.13.16 and 3.14.9, and Python 3.9 always warns.

### Fixed

- **`naclfile.zstd` and `naclfile.tar`: an interrupted `close()` no longer seals a partial file**, nor replaces the previous one with `atomic=True`: the file is aborted (NACL-7-01).
- `tar`: an exception in a `with` block closes the file at once (NACL-7-04).
- `tar`: the options of `tarfile` (`format`, `dereference`, `errorlevel`, `pax_headers`...) no longer raise `TypeError` (NACL-7-05).
- `zstd` and `tar`: `write_buffer_size` is accepted (NACL-7-06).

### Known issues

- Text mode: an interrupted `close()` can leave a partial or empty file, even with `atomic=True` (NACL-7-03, in `cofferfile`). See `SECURITY.md`, *Known issues*.

### Documentation

- `SECURITY.md`: supported versions, known issues. `README.md` and `UPGRADING.md`: 2.1 notes.
- The duplicated *Fixed* section of 2.0.1 is removed.


## [2.0.1] - 2026/12/21

### Fixed

- **A bad zstd or tar option no longer empties the existing file**, with or without `atomic=True` (found by the
  `cofferfile` audit v8.0, v8-C-2). The options of a `w` or `x` opening are tried on a scratch buffer before
  the file is opened, and a constructor which fails later calls `abort()` before `close()`.

### Added

- `AUDITS.md`: report v6.0 (dynamic audit: fuzzing of the container, boundary tests, compatibility with the files written by the previous releases, the dependency on the engine).
- `tests/test_audit_v6_limits.py`: boundary and adversarial tests (exact size limits, exhaustive bit-flip and truncation sweeps, the copy of the header, real files written by naclfile 0.0.6 and 1.0.1, known answers of the three KDF profiles, appending, reads and seeks checked against a reference model, hostile tar members).

### Changed

- Requires `cofferfile>=2.0.2,<3`. 2.0.0 and 2.0.1 read by small blocks in a time quadratic in the size of the file (32 MiB with `read(8888)`: 8.7 s and 84 MiB, 0.13 s and 0.5 MiB with 2.0.2), accept any `permissions` (`-1` created a file with the mode `0o7777`) and accept a modified reserved word of the chunk header (audit NACL-6-02). With `atomic=True` the umask now applies to an explicit `permissions`, like for a plain file.

### Fixed

- The constructor docstrings of `NaclFile` and of `naclfile.zstd.NaclFile` no longer talk about a Fernet key and a gzip file header; they describe `secret_key`, `allow_legacy`, `permissions` and the size of an encrypted chunk (audit U-1, NACL-6-05).
- `test_a_higher_integer_level_compresses_better_than_a_lower_one` failed about 3 % of the runs: it compared the sizes of random data at two zstd levels. It uses a fixed text now (audit NACL-6-04).
- `test_reading_with_small_blocks_does_not_buffer_the_file` failed once in CI (a peak of 2.5 MiB against a limit of 1 MiB, a spike of the test process): the limit is half the file and the smallest of 3 measurements is used (audit NACL-6-08). `tests/conftest.py` prints the versions of `cofferfile`, `naclfile`, `pynacl`, `pyzstd` and `coverage` in the header.

### Security

- Files written by 1.0.x (format 1, cipher suite 0, the 1.0.1 on PyPI included) can be altered without the key when they are read with the default `allow_legacy=True`: the header of their chunks is not authenticated, so every chunk can be turned into a legacy one and chunks can be dropped, reordered or cut without any error. Read them with `allow_legacy=False` and rewrite them with 2.x. The files written by 2.0 are not affected, and nothing can be done in the code for the old ones (audit NACL-6-01). Documented in `SECURITY.md` and `README.md`.

### Documentation

- `SECURITY.md` and `README.md`: the guarantees on the order, the number and the end of the chunks do not hold at stream boundaries while `allow_legacy=True` (the default); how to find and rewrite the files of 1.0.x; `max_chunk_size` must be at least `chunk_size + 98`; a writer must be closed (`with` or `close()`: the order in which the garbage collector finalizes a file dropped without it is not fixed, audit NACL-6-03); the engine must be 2.0.2 or later.
- `SECURITY.md`: the link to the upgrade notes points to the `UPGRADING.md` of this repository.


## [2.0.0] - 2026/12/17

### Added

- Cipher suite 1: a copy of the header is put in front of the data, where the Poly1305 MAC of the SecretBox covers it (32 bytes per chunk).
- New options of `open()` and of the constructors: `atomic`, `verify_append` (default `True`), `permissions` and `nofollow`.
- `max_chunk_size` option of `open()`, of the class and of the `zstd` and `tar` layers: the biggest encrypted chunk a reader accepts, 64 MiB by default (finding v2-C-2).
- `derive(allow_weak=...)` and `derive(normalize=...)` (Unicode normalization form applied to a `str` password before it is encoded; off by default, so no key changes).
- `SECURITY.md` (supported versions, private reporting of vulnerabilities, what is and is not protected).

### Changed

- Requires `cofferfile>=2.0.0,<3`.
- **Files written by 2.0 can not be read by 1.0.x** (`UnsupportedVersionError: Unsupported cipher suite 1`): cipher suite 1 is written by default. 2.0 reads every file written by 1.0.x and by the original release. Appending with 2.0 to a 1.0.x file makes it unreadable by 1.0.x. Upgrade the readers first: look at UPGRADING.md.
- New files are created with mode 0600 whatever the umask (use `permissions=` for another mode). Existing files are never touched.
- `derive()` refuses an empty password (`ValueError`), and explicit cost overrides are floored (see below). The salt was already validated by the backend. Keys derived with the default or the frozen profiles are unchanged.
- A wrong key or modified data raises `AuthenticationError`, which is also an instance of the error of the crypto backend (existing `except` clauses still work).
- An exception leaving the `with` block of a writer aborts the file: a reader reports it as truncated (`TruncatedError`) instead of accepting a partial file.
- Invalid zstd option keys raise `TypeError` (they were silently dropped).
- Explicit `ops` and `mem` of `derive()` below the weakest frozen profile (3 passes, 256 MiB) are refused (finding v2-C-3); `allow_weak=True` accepts them and gives the same key.
- Release process: a tag `vX.Y.Z` triggers the GitHub workflow (build, TestPyPI rehearsal that never blocks, PyPI with Trusted Publishing, GitHub release). `make release` runs the checks, regenerates the doc, then pushes the commit and the tag; manual `twine upload` is refused (no provenance attestation).

### Fixed

- `NaclCryptor.derive()` refuses a `key_len` other than 32 (`ValueError`) before running Argon2: SecretBox cannot use any other size (finding NACL-4-01).
- `NaclCryptor.derive()` accepts `bytearray` and `memoryview` salts like the other cryptors; they are converted to `bytes`. A `str` salt is still refused (`TypeError`) and the salt must still be exactly 16 bytes (finding NACL-4-05).
- The docstring of `open()` no longer names `FernetFile` (finding NACL-4-06).

### Documentation

- UPGRADING.md has a 1.0.x to 2.0 section.
- README: the key example imports `SecretBox`; the Security section states the 512 MiB cost of the default KDF profile.
- AUDITS.md: report v5.0 (verification of the v4.0 remediation), report index and ordering fixed.


## [1.0.1] - 2026/12/07

### Changed

- pypi duplicate


## [1.0.0] - 2026/12/06

### Added

- Add support for python 3.13 and 3.14

### Changed

- Use new file format (Can break your old crypted files. Look at UPGRADING.md and test it)
- Add argon2id and use it by default (Can break your old crypted files. Look at UPGRADING.md and test it)


## [0.0.5] - 2025/03/22

### Changed

- Update derivation function


## [0.0.4] - 2025/02/24

### Changed

- Test github publishing


## [0.0.3] - 2025/02/13

### Added

 - Add key derivation function (experimental)


## [0.0.2] - 2025/02/13

### Added

- Add tests for small files


## [0.0.1] - 2025/02/11

### Added

- Initial release
- Splitted from FernetFile

