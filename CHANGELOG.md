# Change Log

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/)
and this project adheres to [Semantic Versioning](http://semver.org/).

## [Unreleased]


## [2.0.0] - 2026/12/13

### Added

- Cipher suite 1: a copy of the header is put in front of the data, where the Poly1305 MAC of the SecretBox covers it (32 bytes per chunk).
- New options of `open()` and of the constructors: `atomic`, `verify_append` (default `True`), `permissions` and `nofollow`.
- `max_chunk_size` option of `open()`, of the class and of the `zstd` and `tar` layers: the biggest encrypted chunk a reader accepts, 64 MiB by default (finding v2-C-2).
- `derive(allow_weak=...)`.
- `SECURITY.md` (supported versions, private reporting of vulnerabilities, what is and is not protected); GitHub Actions pinned by commit SHA and kept up to date by `dependabot.yml`.

### Changed

- Requires `cofferfile>=2.0.0,<3`.
- **Files written by 2.0 can not be read by 1.0.x** (`UnsupportedVersionError: Unsupported cipher suite 1`): cipher suite 1 is written by default. 2.0 reads every file written by 1.0.x and by the original release. Appending with 2.0 to a 1.0.x file makes it unreadable by 1.0.x. Upgrade the readers first: look at UPGRADING.md.
- New files are created with mode 0600 whatever the umask (use `permissions=` for another mode). Existing files are never touched.
- `derive()` validates its inputs: a salt must be bytes-like and at least `salt_len` bytes, and explicit cost overrides are floored (see the floors below). Keys derived with the default or the frozen profiles are unchanged.
- A wrong key or modified data raises `AuthenticationError`, which is also an instance of the error of the crypto backend (existing `except` clauses still work).
- An exception leaving the `with` block of a writer aborts the file: a reader reports it as truncated (`TruncatedError`) instead of accepting a partial file.
- An unknown cryptor name raises `ValueError` (was `IndexError`), a cryptor given as a class `TypeError`, no filename and no fileobj `ValueError`; `write_buffer_size` is validated before the file is opened.
- Explicit `ops` and `mem` of `derive()` below the weakest frozen profile (3 passes, 256 MiB) are refused (finding v2-C-3); `allow_weak=True` accepts them and gives the same key.

### Fixed

- Security (v2-C-1): a chunk whose format and suite words were both rewritten to 0 is refused (`AuthenticationError`) instead of being accepted as a legacy chunk. Reading side only: nothing which is written changes.

### Documentation

- UPGRADING.md has a 1.0.x to 2.0 section.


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

