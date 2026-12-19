# Change Log

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/)
and this project adheres to [Semantic Versioning](http://semver.org/).

## [Unreleased]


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

