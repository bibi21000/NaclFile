# Upgrading NaclFile

NaclFile is part of the [CofferFile](https://github.com/bibi21000/CofferFile)
family: the chunk format, the cipher-suite versioning and the KDF-profile rules
are defined and documented in the engine's
[UPGRADING.md](https://github.com/bibi21000/CofferFile/blob/main/UPGRADING.md).
This file only lists what is specific to the PyNaCl (SecretBox) wrapper. The
security audit of 2026-12 lives in [AUDITS.md](AUDITS.md).

Three independent things are versioned:

| what | where stored | written by default | read |
|------|--------------|--------------------|------|
| chunk format (integrity of the sequence) | header word 1 of every chunk | `CURRENT_FORMAT_VERSION` (2, set by the engine) | all versions |
| cipher suite (algorithm, nonce layout, header authentication) | header word 2 of every chunk | `NaclCryptor.SUITE_VERSION` (1) | all versions |
| key derivation profile | **nowhere** - your application keeps it | strongest profile (3) | all profiles, `derive(profile=n)` |

## Upgrading to 3.0

`naclfile` 3.0 needs Python 3.11+ and `cofferfile` 3.

### Compatibility

| file written by | read by 3.0 | read by 2.x |
|---|---|---|
| before 1.0 (format 0) | only with `allow_legacy=True` | see the 2.x notes below |
| 1.0.x (format 1, suite 0) | yes | yes |
| 2.0, 2.1 (format 1, suite 1) | yes | yes |
| 3.0 (format 2) | yes | **no** (`UnsupportedVersionError`) |
| 3.0 with `format_version=1` | yes | yes |

Keys and KDF profiles do not change.

### Procedure

1. Move to Python 3.11 or later.
2. Upgrade `naclfile` and `cofferfile` together.
3. Upgrade **every reader before the first writer**. During a rolling upgrade, write with `format_version=1`.
4. Convert the files you keep (optional):
   `cofferf convert --cipher nacl --key-file KEY --dry-run FILE...`, then with `--backup` instead of `--dry-run`.

### What may break in your code

| change | what to do |
|---|---|
| `allow_legacy` is `False` | convert the legacy files, or pass `allow_legacy=True` |
| appending to a 1.x / 2.x file with format 2 is refused | convert it, or append with `format_version=1` |
| `cat a b` of two files is refused | append with mode `'a'` |
| a second appender raises `BlockingIOError` (POSIX) | retry, or serialise the writers |
| `close()` leaves your `fileobj` open | close it yourself |
| symbolic links are refused when writing | pass `nofollow=False` |
| tar mode `'a'` works and rewrites the archive | remove the handling of `io.UnsupportedOperation` |
| encrypted chunks are bigger | review a `max_chunk_size` set close to `chunk_size` |

New arguments: `context=` and `anchor=`. The full list is in the engine's
[UPGRADING.md](https://github.com/bibi21000/CofferFile/blob/main/UPGRADING.md).

## What changed

### In 2.1 (coming from 2.0.x)

Same file format and same keys: nothing to rewrite. `cofferfile` 2.1.0 or later
is now required (`pip` upgrades it). With it:

* a writer which is not closed is aborted: make sure every writer is in a
  `with` block or calls `close()`;
* after a failed write `close()` raises `OSError`;
* `allow_legacy`, `allow_weak` and `unsafe` must be real `bool` values;
* more Python versions raise `UnpatchedTarfileWarning` on extraction (if your
  tests turn warnings into errors, upgrade Python).

An exception during `close()` now leaves `zstd` and `tar` files unsealed (and
discards an `atomic=True` write). Read *Known issues* in [SECURITY.md](SECURITY.md)
before relying on `atomic=True` in text mode.

### In 2.0 (coming from 1.0.x)

2.0 is a major release: the files it writes use cipher suite 1 and **can not be
read by 1.0.x** (`UnsupportedVersionError`), while 2.0 reads every file written
by 1.0.x. Keys derived from a password are unchanged (same default profile, same
frozen profiles). Upgrade the programs which read the files first, together with
`cofferfile` (this package requires `cofferfile>=2.0.0,<3`).

* **Suite 1 (header authentication)** — SecretBox has no associated data, so a
  copy of the 32-byte chunk header is put at the start of the encrypted data,
  where the Poly1305 tag authenticates it (cost: 32 bytes per chunk). A
  modified header fails the authentication and raises `AuthenticationError`.
  Files written by 1.0.x (suite 0) are still readable; rewrite them to
  get the protection.
* **2026-12 audit** — no code change; the audit documented the 512 MiB cost of
  the default profile (N-1) and the legacy-only status of the argon2i profile
  (N-2), both pinned by tests.
* **2026-12 hardening (implemented in the engine)** — new files are created
  private (0600) by default and invalid parameters raise earlier with
  actionable errors, and the engine's `derive()` validates its salts and
  floors the KDF costs. NaclFile keeps its backend-enforced
  exactly-16-byte salt (F-1 immunity); explicit `ops` and `mem` are now refused below the
  weakest frozen profile (3 passes, 256 MiB; finding v2-C-3) unless `allow_weak=True` (same key).
* **Downgrade guard (finding v2-C-1)** — a suite 1 chunk whose format and suite words were both rewritten to 0 used to be accepted as a legacy chunk, without any check of the sequence. It is now refused (`AuthenticationError`). Nothing which is written changes. Found before the release: no published version has a cipher suite 1, so none was affected. Needs the 2.0 `cofferfile` (`Cryptor._refuse_header_copy`).
* **`max_chunk_size`** (finding v2-C-2) — new option of `open()`, of the class and of the `zstd` and
  `tar` layers: the biggest encrypted chunk a reader accepts (default 64 MiB). Lower it for files you do
  not trust. The `atomic=True` temporary name (v2-C-5), the entry point check (F-13) and the
  `UnpatchedTarfileWarning` (v2-C-12) come from the engine: see its UPGRADING.md and [SECURITY.md](SECURITY.md).

### In 1.0 (coming from an older release)

* **KDF** — since 1.0, the default profile is 3 (argon2id, 8 passes, 512 MiB); the same
  password and salt give a different key than with the previous default. Note
  the memory cost of `derive()` (512 MiB per call): pick profile 2 or explicit
  lower limits for untrusted-frequency contexts (see the README and
  [SECURITY.md](SECURITY.md)).

## Keys derived from a password

The salt and the profile are not stored in the encrypted file: keep them with
your data. libsodium enforces an exactly-16-byte salt and its own cost floors;
the project refuses `ops` below 3 and `mem` below 256 MiB (`allow_weak=True` to accept them); explicit `ops`, `mem` and `algo` override the profile.

| profile | parameters | notes |
|---------|-----------|-------|
| 1 | argon2i, 8 passes, 512 MiB | the first releases — **legacy, do not use for new keys** |
| 2 | argon2id, 3 passes, 256 MiB | previous default; the lighter choice |
| 3 | argon2id, 8 passes, 512 MiB | **current default** |

```python
# Opening old data: pass the profile explicitly with the old salt
salt = load_salt_from_somewhere()
_, key = naclfile.NaclCryptor.derive(password, salt, profile=2)

# Migrating: derive a new key with a new salt, rewrite the file, and store
# the profile with the salt.
salt, new_key = naclfile.NaclCryptor.derive(password)
save(salt=salt, profile=naclfile.NaclCryptor.KDF_PROFILES.default)
```

## Legacy files and strict mode

Read the full recipes (finding the old files with
`cofferfile.read_format_info`, streaming rewrite, deployment order) in the
engine's [UPGRADING.md](https://github.com/bibi21000/CofferFile/blob/main/UPGRADING.md).
In short: a file must be rewritten when `info.has_legacy` is true (format 0
chunks) or `0 in info.suite_versions` (written by 1.0.x: its headers are not
authenticated; `info.is_current` only looks at the chunk format). Once every
file is rewritten, refuse the legacy format with
`naclfile.open(path, "rb", secret_key=key, allow_legacy=False)`.

The engine-level hardening is implemented (files default to mode 0600,
`derive()` validates its salts and floors the KDF costs) and applies to
this wrapper too. Still planned: `allow_legacy=False` becoming the default
for reads — see the *Hardening from the security audits* section of the engine's
[UPGRADING.md](https://github.com/bibi21000/CofferFile/blob/main/UPGRADING.md).

## For maintainers

* **Add a KDF profile**: append a frozen-literal entry to
  `NaclCryptor.KDF_PROFILES` and make it the `default`; never edit an existing
  profile and never compute a value from a PyNaCl/libsodium constant (they may
  change). Compute the known-answer keys with the new profile and add them to
  `tests/test_kdf.py`, then add a row to the table above.
* **Change the cipher**: move the current `_decrypt` logic to
  `_decrypt_suite_1`, implement the new `_encrypt` / `_decrypt` and bump
  `SUITE_VERSION`. SecretBox has no associated data: keep the
  header-copy-then-compare pattern (`_encrypt_aad` / `_decrypt_aad`), with a
  32-byte-per-chunk cost.
* **Key format**: a `secret_key` must be exactly 32 bytes (`SecretBox`
  enforces it); the key itself is never echoed in error messages.
