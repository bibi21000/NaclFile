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
| chunk format (integrity of the sequence) | header word 1 of every chunk | `CURRENT_FORMAT_VERSION` (1, set by the engine) | all versions |
| cipher suite (algorithm, nonce layout, header authentication) | header word 2 of every chunk | `NaclCryptor.SUITE_VERSION` (1) | all versions |
| key derivation profile | **nowhere** - your application keeps it | strongest profile (3) | all profiles, `derive(profile=n)` |

## What changed in recent releases

* **Suite 1 (header authentication)** — SecretBox has no associated data, so a
  copy of the 32-byte chunk header is put at the start of the encrypted data,
  where the Poly1305 tag authenticates it (cost: 32 bytes per chunk). A
  modified header fails the authentication and raises `AuthenticationError`.
  Files of the previous releases (suite 0) are still readable; rewrite them to
  get the protection.
* **KDF** — the default profile is 3 (argon2id, 8 passes, 512 MiB); the same
  password and salt give a different key than with the previous default. Note
  the memory cost of `derive()` (512 MiB per call): pick profile 2 or explicit
  lower limits for untrusted-frequency contexts (see the README and
  [SECURITY.md](SECURITY.md)).
* **2026-12 audit** — no code change; the audit documented the 512 MiB cost of
  the default profile (N-1) and the legacy-only status of the argon2i profile
  (N-2), both pinned by tests.
* **2026-12 hardening (implemented in the engine)** — new files are created
  private (0600) by default and invalid parameters raise earlier with
  actionable errors, and the engine's `derive()` validates its salts and
  floors the scrypt costs. NaclFile keeps its backend-enforced
  exactly-16-byte salt (F-1 immunity) and cost floors.

## Keys derived from a password

The salt and the profile are not stored in the encrypted file: keep them with
your data. libsodium enforces an exactly-16-byte salt and floors the cost
parameters; explicit `ops`, `mem` and `algo` override the profile.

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
In short: `info.has_legacy` tells you a file must be rewritten; once every
file is rewritten, refuse the legacy format with
`naclfile.open(path, "rb", secret_key=key, allow_legacy=False)`.

The engine-level hardening is implemented (files default to mode 0600,
`derive()` validates its salts and floors the scrypt costs) and applies to
this wrapper too. Still planned: `allow_legacy=False` becoming the default
for reads — see the *Planned hardening* section of the engine's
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
