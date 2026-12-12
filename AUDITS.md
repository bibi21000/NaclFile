# AUDITS — Security & Robustness audit reports for NaclFile

This file accumulates the security and robustness audits of NaclFile. Each
report is versioned and dated; new reports are appended below the last one,
so that reports can be archived and compared over time.

The shared engine (`cofferfile`) has its own report:
[CofferFile/AUDITS.md](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md) —
findings of the engine that also apply here are referenced by its IDs (F-n).
Sibling reports: [AesFile](https://github.com/bibi21000/AesFile/blob/main/AUDITS.md),
[FernetFile](https://github.com/bibi21000/FernetFile/blob/main/AUDITS.md),
[TinkFile](https://github.com/bibi21000/TinkFile/blob/main/AUDITS.md).

---

## Report v1.0 — 2026-12-12

| Field | Value |
|---|---|
| **Report version** | 1.0 |
| **Date** | 2026-12-12 (UTC) |
| **Auditor** | Vibe Code — async software-engineering agent (Mistral AI) |
| **Agent / model version** | `zai-glm-5-3-flash-vibe-free` |
| **Audited repository** | https://github.com/bibi21000/NaclFile (commit `2f1dddf`, branch `main`) |
| **Package version** | `naclfile` 1.0.1 (engine: `cofferfile` 1.0.1) |
| **Scope** | `naclfile/` sources (345 LOC: `__init__.py`, `tar.py`, `zstd.py`), packaging metadata, test suite |
| **Threat model** | An attacker who can modify or provide an encrypted file without knowing the key; a caller who passes hostile or mistyped parameters; resource exhaustion via hostile files |

*Report updated in place on 2026-12-12 after the remediation pass (N-1, N-2):
no separate report version was issued.*

### 1. Executive summary

**Verdict: no critical or high vulnerability found.** NaclFile is the
strictest of the four wrappers on input validation: PyNaCl/libsodium
enforces an exactly-16-byte salt for the KDF and a 32-byte key for
`SecretBox`, so the engine's unvalidated-salt finding (F-1) is effectively
neutralized here, and cost overrides are floored by libsodium (verified:
`ops=0`, `memlimit<8192`, wrong-length salts all raise). Cipher suite 1
authenticates the chunk header through an embedded, `compare_digest`-checked
copy (verified). Remaining items are inherited from the engine (legacy
downgrade, umask permissions) plus one memory-exhaustion caveat on the
default KDF profile. **Both project-specific findings (N-1, N-2) are now
addressed by prominent documentation** (package docstring, README,
`SECURITY.md`) **and pinned by tests**: the profiles are frozen by design
(never edit one, add a new one), so changing the default cost would break
the derivations of existing users and is out of scope.

| Severity | Count |
|---|---|
| Critical / High | 0 |
| Medium | 3 (F-3, F-5, and N-1 operational — documented) |
| Low | 2 (F-6, F-8) |
| Info | 3 (N-2 — documented, F-4, F-9) |

### 2. Method and environment

Full read of the three modules; KDF and key boundary probing (salt lengths
15/16/17, ops/memlimit floors, algo validation); tampering tests through the
public API; full test suite run; `ruff` (clean), `bandit` (clean),
`pip-audit`. Environment: Python 3.12.14, Linux, `PyNaCl` 1.6.2,
`cofferfile` 1.0.1.

### 3. Design review — what holds up

* **SecretBox (XSalsa20-Poly1305), chunk by chunk.** PyNaCl generates a
  fresh 24-byte random nonce per `encrypt()` call; verified that the same
  plaintext never encrypts twice to the same bytes and that two files of
  identical data differ.
* **Header authentication (suite 1).** A copy of the chunk header is
  prepended to the plaintext inside the box; the reader compares it with
  `hmac.compare_digest` (constant time). Flipping the format-version word of
  a chunk header fails with `AuthenticationError`, which is also a
  `CryptoError` so existing except-clauses keep working (verified).
* **Key handling.** `SecretBox(key)` enforces exactly 32 bytes
  (`ValueError`); `str`/`int` keys are refused (`TypeError`); the key is
  never echoed in error messages; a bad key raises *before* any file is
  opened, so nothing is truncated (verified).
* **KDF.** The best-designed profiles of the family: frozen **literal**
  libsodium constants (so a future PyNaCl constant change cannot silently
  change derived keys), three profiles (1: argon2i 8 passes/512 MiB — the
  original default; 2: argon2id 3 passes/256 MiB; 3: argon2id 8 passes/
  512 MiB — RFC-aligned, the current default), plus an `_ALGO_LIMITS`
  fallback when only the algorithm is overridden. The backend enforces
  `salt` exactly 16 bytes, `memlimit >= 8192` and `opslimit >= 1`
  (verified) — stronger input validation than the other wrappers.
* **Layering.** `naclfile.tar.TarFile` (safe extraction filter,
  abort-on-error) over `naclfile.zstd.NaclFile` over the encrypted file —
  consistent with the engine; `tests/test_tar_safe_extraction.py` covers the
  extraction filter explicitly.

### 4. Findings

| ID | Severity | Where | Finding |
|---|---|---|---|
| N-1 | **Medium** (operational) — **Documented** | `NaclCryptor.derive` (default profile 3) | **The default KDF allocates 512 MiB of memory** (argon2id, 8 passes). Any process that calls `derive()` with attacker-influenced frequency (e.g. a login endpoint deriving a key per attempt) becomes a memory-amplification target: a handful of concurrent requests exhausts a 1–2 GiB host. **Addressed:** the cost and the lighter-profile guidance are now stated in the `NaclCryptor` docstring, in a dedicated README section ("A note on the KDF memory cost") and in `SECURITY.md`; the default profile itself is pinned by `tests/test_audit_edges.py::test_default_kdf_profile_is_pinned` so it can not change silently. Changing the default profile would break the derivations of existing users (profiles are frozen by design) and is out of scope. |
| N-2 | **Info** — **Documented** | profile 1 | **argon2i (profile 1) is retained for backward compatibility.** argon2i is the older trade-time-for-side-channel-resistance variant, superseded by argon2id; it stays reachable only via `profile=1`, which is the right choice — do not delete it (old keys), do not promote it either. **Addressed:** the legacy status is now stated in the `NaclCryptor` docstring, the README and `SECURITY.md`, and pinned by `tests/test_audit_edges.py::test_argon2i_profile_is_legacy_only` (argon2i reachable only through profile 1, never by default). |
| F-1 | **n/a** | `NaclCryptor.derive` | **Not exposed here**: libsodium refuses any salt whose length is not exactly `SALTBYTES = 16` (verified for 0/15/17 bytes), which matches the profile `salt_len`. This wrapper is immune to the engine's unvalidated-salt finding — worth keeping as a regression test (already added). |
| F-2 | **n/a** | `NaclCryptor.derive` | Not exposed: libsodium floors the costs (`ops >= 1`, `memlimit >= 8192`) — verified. Overriding down to "weak" remains possible but never *invalid*. |
| F-3 | **Medium** (residual, confirmed) | engine | **Legacy downgrade via the unauthenticated chunk header** while `allow_legacy=True` (default). Applies to NaclFile files exactly as to the engine. |
| F-4 | **Info** | engine | Reserved header words ignored and unauthenticated. |
| F-5 | **Medium** (hygiene) | engine | **New files inherit the umask** (0644) instead of 0600. |
| F-6 | **Low** (UX) | engine | Confusing error paths (`IndexError` for an unknown cryptor, `FileNotFoundError: ''` with no filename/fileobj). |
| F-8 | **Low** | engine | `write_buffer_size` not validated by the library. |
| F-9 | **Info** | engine | TOCTOU window between the append-mode tail check and the final open (mitigated by `nofollow=True`). |

### 5. Supply chain

`pip-audit`: **no known vulnerabilities** in `PyNaCl` 1.6.2 or `cofferfile`
1.0.1. PyNaCl bundles libsodium and is actively maintained. `bandit`: clean.
The dependency pin is loose (`PyNaCl`); a documented minimum (e.g.
`>= 1.5`) and a note that libsodium constant changes are guarded by the
frozen profiles would be welcome.

### 6. Test suite

Full suite: **161 passed** (138 before this audit + 23 added).
`tests/test_audit_edges.py` covers key length/type boundaries, error
hygiene, no-truncation-on-bad-key, nonce freshness, tamper/wrong-key
detection (payload and header), `AuthenticationError` ↔ `CryptoError`
compatibility, KDF floors (ops/memlimit/algo/profile), the exactly-16-byte
salt property (F-1 immunity proof), the empty-password refusal, and two
new tests pinning the default KDF profile (N-1) and the legacy-only status
of the argon2i profile (N-2).

### 7. Verification of the remediation pass

* `ruff check naclfile/` (the CI lint scope) — clean.
* Full test suite: **161 passed**.

### 8. Prioritized recommendations

1. **F-5** — default new files to 0600 (engine change, benefits all).
2. **F-6/F-8** — error-message and parameter-validation cleanups.
3. **F-3** — plan the `allow_legacy=False` default after a rewrite pass.

### 9. Report history

| Version | Date | Auditor | Changes |
|---|---|---|---|
| 1.0 | 2026-12-12 | Vibe Code (`zai-glm-5-3-flash-vibe-free`, Mistral AI) | Initial full audit; 9 findings; 21 boundary tests added (`tests/test_audit_edges.py`). Updated in place the same day after the remediation pass: N-1 and N-2 documented (docstring, README, `SECURITY.md`), default-profile and legacy-argon2i tests added |

---
*End of report v1.0.*
