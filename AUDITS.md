# AUDITS — Security & Robustness audit reports for NaclFile

This file accumulates the security and robustness audits of NaclFile. Reports are
versioned and dated; **the newest report comes first** and older ones are kept
unmodified below it, so that reports from different auditors can be archived and
compared over time.

The shared engine (`cofferfile`) has the master report, with the cross-project
summary of all findings: [CofferFile/AUDITS.md](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md).
Findings of the engine are referenced here by their IDs (`F-n` for report v1.0,
`v2-C-n` for report v2.0). Sibling reports: [CofferFile (engine)](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md) · [AesFile](https://github.com/bibi21000/AesFile/blob/main/AUDITS.md) · [FernetFile](https://github.com/bibi21000/FernetFile/blob/main/AUDITS.md) · [TinkFile](https://github.com/bibi21000/TinkFile/blob/main/AUDITS.md).

| Report | Date | Auditor | Agent / version |
|---|---|---|---|
| **v3.0** (below, first) | 2026-12-12 | OpenAI | GPT-6 (ChatGPT) |
| v2.0 | 2026-12-12 | Claude (Anthropic) | Claude Sonnet 5.5 |
| v1.0 | 2026-12-12 | Vibe Code (Mistral AI) | zai-glm-5-3-flash-vibe-free |

---

## Report v3.0 — 2026-12-12

| Field | Value |
|---|---|
| **Report version** | 3.0 — independent reassessment; prior reports preserved below |
| **Date** | 2026-12-12 |
| **Auditor** | OpenAI — ChatGPT |
| **Agent / model version** | GPT-6 |
| **Repository** | https://github.com/bibi21000/NaclFile |
| **Reviewed baseline** | 2c5d4173c789e5e16fef717b2fb0c03482c88e0e (main, before this audit's test-only commit) |
| **Scope** | Public source files, packaging metadata, existing AUDITS.md and boundary/security tests; cross-project engine interactions where applicable |
| **Method** | Static source review and review of existing audit evidence/tests; no local execution, fuzzing, dependency advisory scan, full clone or release artifact verification in this pass |
| **Test status** | A new hostile chunk-length boundary test was committed in this audit; execution has not been verified |
| **Limitations** | Findings attributed to v2.0 are carried forward unless explicitly stated otherwise; this report does not claim to reproduce them |

### 1. Executive summary

This is an independent source-level reassessment, not a claim of completed dynamic penetration testing. No new critical/high issue is asserted from this pass. The most important inherited risks are the Fernet/NaCl legacy downgrade, the AES mutable-key aliasing issue, weak caller-supplied KDF overrides, and the inability of wrappers to configure the unauthenticated chunk-size ceiling. Release parity between GitHub HEAD and published packages remains a release gate requiring a fresh artifact comparison.

### Project-specific review

NaclFile uses PyNaCl SecretBox (XSalsa20-Poly1305). SecretBox provides authenticated encryption but has no associated-data parameter; suite-v1 therefore embeds a copy of the chunk header in encrypted plaintext and checks it after decryption.

### Findings carried forward

- **v2-C-1 — Medium, inherited:** the previous report found the (format=0, suite=0) downgrade bypasses the suite-v1 embedded-header comparison and routes NaCl into legacy handling without sequence protection. Chunk removal, reordering and cross-file substitution become possible. Disable legacy acceptance for untrusted inputs until fixed.
- **v2-C-3 — Low, inherited:** weak Argon2 overrides are accepted; enforce safe floors on memory and operation count for caller-supplied settings.
- **v2-N-1/2/3 — Info:** previous report notes inconsistent salt-type handling, unsupported/non-useful derived key lengths and a copied docstring. Clarify and normalize the API contract; reject unsupported key lengths early.
- **v2-C-2 / v2-C-6 — Low / Medium inherited:** wrapper cannot expose a lower maximum encrypted chunk size; published artifact/repository divergence needs verification and correction.

### Additional review notes

- SecretBox has no AAD. Keep authenticated inner-header comparison mandatory for every accepted suite and fail closed on legacy downgrade attempts. Do not infer integrity from the outer cleartext header alone.
- NaCl nonce and key sizes are fixed by the backend. Validate key and salt types and lengths before opening/truncating a destination file.
- KDF profiles are deliberately expensive; avoid tests that invoke production defaults repeatedly. Use test-only explicit fast parameters while ensuring production defaults remain strong.
- Wrapper package metadata declares cofferfile without a lower bound. Add a tested minimum version and test supported PyNaCl/engine combinations.
- README/docstrings should distinguish SecretBox and its lack of AAD from AEAD APIs that accept associated data.

### Review scope and confidence

Source-level review of NaCl wrapper, package metadata and existing report/test material. Findings v2-C-1, v2-C-3 and v2-N-* are carried forward, not independently reproduced. No fresh fuzzing, runtime test execution, dependency scan or package-index comparison was performed. The new boundary test has been committed but not executed.

### Cross-project hardening priorities

1. Fix and remove strict xfails only after the relevant regression tests pass; never convert a known failure into a passing characterization test without documenting the risk.
2. Add max_chunk_size to each public wrapper and propagate it consistently through constructors, open(), tar and zstd adapters. Use a conservative reader default for untrusted inputs.
3. Fix the Fernet/NaCl suite-0 downgrade and add tests proving that legacy ciphertext remains readable while downgraded suite-v1 ciphertext is rejected.
4. Copy mutable key inputs defensively (AesFile) and validate every key/KDF argument before opening or truncating a destination.
5. Set tested minimum dependency versions, constrain supported versions, and verify wheel/sdist contents against the exact Git tag before publishing.
6. Pin CI actions to full commit SHAs, enable automated dependency updates, and ensure release workflows use OIDC and protected environments.
7. Define a real private vulnerability-reporting channel in SECURITY.md and replace template version claims with the project's actual support policy.
8. Add CI jobs for boundary tests across supported Python/backend versions, plus periodic fuzzing (Atheris or Hypothesis) for parser, chunk framing and archive extraction.

### New test committed by this audit

tests/test_gpt6_boundaries.py introduces a hostile chunk header whose declared encrypted payload length is one byte above MAX_CHUNK_SIZE, while providing no payload. Expected behaviour: the reader raises ValueError before attempting to buffer the declared payload. This is a deterministic boundary regression test, not a fuzzing campaign. Run the complete project test suite and the new test in CI before relying on it.

### Verification record

- Repository metadata and source files were retrieved from GitHub on 2026-12-12.
- Existing audit reports and test suites were inspected; earlier findings are cited by their stable IDs.
- No test command was executed by this agent; no pass/fail count is claimed.
- No code in the cryptographic implementation was modified; only the new test file and this report were added.

---
## Report v2.0 — 2026-12-12

| Field | Value |
|---|---|
| **Report version** | 2.0 (independent second audit; v1.0 is kept below as an archive) |
| **Date** | 2026-12-12 (UTC) |
| **Auditor** | Claude — AI assistant by Anthropic |
| **Agent / model version** | Claude Sonnet 5.5 (`claude-sonnet-5-5`) |
| **Audited repository** | https://github.com/bibi21000/NaclFile — commit `dd251d8`, branch `main` (HEAD, **unreleased**, see v2-C-6) |
| **Package version** | `naclfile 1.0.1` (engine `cofferfile` 1.0.1 at `201b99d`) |
| **Scope** | `naclfile/` sources (450 LOC), `tar`/`zstd` layers, packaging, tests; behaviour through the engine; PyPI sdist vs HEAD |
| **Threat model** | Attacker who can modify/truncate/splice or provide an encrypted file without the key; caller passing hostile or mistyped parameters; resource exhaustion; local attacker on a shared directory; release/supply-chain hygiene |
| **Previous report** | v1.0 — Vibe Code (Mistral AI), archived unmodified below |

Method, environment, evidence and the engine findings (`v2-C-n`) are described in the
**[master report v2.0 of CofferFile](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md)**; this report adds what is
specific to NaclFile. 

### 1. Executive summary

**Verdict: no critical or high vulnerability.** NaCl SecretBox (XSalsa20-Poly1305, 192-bit
random nonces) is the most misuse-resistant primitive of the family, and libsodium's
strict inputs (32-byte key, exactly-16-byte salt, argon2 minimums) neutralise several
engine findings. NaclFile is nevertheless **affected by the suite-0 downgrade
v2-C-1** and shares the weak KDF override floors (v2-C-3). The remaining items are
small API inconsistencies.

### 2. Verified strengths

* 6 800 single-bit mutations of an 850-byte file: none changed the plaintext (only reserved words accepted).
* Truncation at all 850 offsets, trailing garbage, chunk drop/swap/replay: refused.
* Key must be exactly 32 `bytes` (a `bytearray` key is refused, so no aliasing, unlike AesFile); salts must be exactly 16 bytes.
* Header downgrade `(0,1)`, `(1,0)`: refused; `(0,0)`: **accepted** (v2-C-1).
* Nonces distinct across 20 chunks.

### 3. Findings

**Specific to NaclFile**

| ID | Severity | Finding |
|---|---|---|
| v2-N-1 | Info | `NaclCryptor.derive` does not use the engine's `_derive_salt`: a `bytearray`/`memoryview` salt (accepted by the other wrappers) raises `TypeError`; salt length is enforced only by libsodium |
| v2-N-2 | Info | `derive(key_len=16)` returns a key that `SecretBox` then refuses |
| v2-N-3 | Info | The `open()` docstring says `FernetFile(filename, mode, secret_key)` (copy-paste) |
| (v1 N-1) | Medium (operational) | Re-confirmed: the default profile allocates 512 MiB (argon2id, 8 passes): do not call `derive()` at attacker-controlled frequency |

**Inherited from the engine** (details and evidence in the master report)

| ID | Severity | Applies to NaclFile? |
|---|---|---|
| v2-C-1 | Medium | **Yes** — `(0,0)` header rewrite accepted; guard validated against the 6 golden legacy NaCl files |
| v2-C-2 | Low | `max_chunk_size` cannot be set through `NaclFile`, `open()`, `.tar` or `.zstd` (`TypeError`, verified): the unauthenticated-allocation cap stays at 64 MiB (same engine path, not measured separately) |
| v2-C-3 | Low | libsodium is the only floor: `ops=1, mem=8192` (8 KiB) derives a key in ~3 ms; default profile 3 (8 passes, 512 MiB) is fine |
| v2-C-4 | Low | Whole streams of other files with the same key can be spliced/reordered (verified on NaclFile) |
| v2-C-5 | Low | `atomic=True` fails for destination names longer than 241 bytes |
| v2-C-6 | **Medium** | The PyPI release of `naclfile` contains none of the hardening (header authentication, salt validation, `0600`, `atomic`, `verify_append`); version number unchanged; `cofferfile` is required without a lower bound |
| v2-C-7 | Low | `SECURITY.md` is the unedited template (no reporting channel) |

**v1.0 items re-verified for NaclFile:** the junit artifact commit was removed; F-1 is neutralised by libsodium (not by the shared helper, v2-N-1).

### 4. Recommendations

1. Apply the engine's v2-C-1 guard in `NaclCryptor._decrypt_suite_0`.
2. Route `derive` through `_derive_salt` (v2-N-1) and validate `key_len == 32` (v2-N-2); add argon2 floors (v2-C-3).
3. Fix the docstring (v2-N-3); keep documenting the 512 MiB default cost (v1 N-1).
4. Engine: release + lower bound, `max_chunk_size`.

### Tests added

`tests/test_audit_boundaries.py` — 58 tests (55 pass, 3 `xfail(strict=True)`);
suite after the change: **214 passed, 3 xfailed**. Boundaries covered: chunk count and
round-trip at every multiple of `chunk_size` ±1 (0, 1 included); truncation at
**every** offset; trailing garbage around the 32-byte header size; two bit flips of
every byte (only reserved header words may be accepted, never altering the data);
single chunk drop/swap/replay; stream splice (characterization); reader returning
1 byte per read; every header downgrade combination; bad keys never truncating an
existing file; wrong key ⇒ `AuthenticationError`; no key material in errors/`repr`;
`derive()` determinism, salt length boundary **for every frozen KDF profile**,
unknown profiles, password types, empty passwords, Unicode normalization, OWASP
guard on the default profile; zstd layer (empty / exact chunk / truncated); tar layer
(member sizes `0, 1, cs-1, cs, cs+1, 3cs`, empty archive, truncated archive, path
traversal refused); `max_chunk_size` reachability and hostile-header refusal.
The `xfail(strict=True)` tests pin the **open** findings: they fail today for the
intended reason and will turn the run red (XPASS) when the finding is fixed, which
is the cue to remove the marker.

### Report history

| Version | Date | Auditor | Changes |
|---|---|---|---|
| 2.0 | 2026-12-12 | Claude Sonnet 5.5 (`claude-sonnet-5-5`, Anthropic) | Independent audit; findings below; boundary tests added; no production code changed |
| 1.0 | 2026-12-12 | Vibe Code (`zai-glm-5-3-flash-vibe-free`, Mistral AI) | archived below |

---
*End of report v2.0.*

---

<!-- ARCHIVE: report v1.0, kept exactly as delivered by the previous auditor (Vibe Code, Mistral AI). Do not edit; add newer reports ABOVE this line. -->

## Archived report v1.0 — 2026-12-12 (Mistral AI)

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
default KDF profile.

| Severity | Count |
|---|---|
| Critical / High | 0 |
| Medium | 3 (F-3, F-5, and N-1 below) |
| Low | 2 (F-6, F-8) |
| Info | 3 (N-2, F-4, F-9) |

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
| N-1 | **Medium** (operational) | `NaclCryptor.derive` (default profile 3) | **The default KDF allocates 512 MiB of memory** (argon2id, 8 passes). Any process that calls `derive()` with attacker-influenced frequency (e.g. a login endpoint deriving a key per attempt) becomes a memory-amplification target: a handful of concurrent requests exhausts a 1–2 GiB host. *Recommendation:* document the cost prominently (`SECURITY.md`/README) so integrators pick a lighter profile for untrusted-frequency contexts. |
| N-2 | **Info** | profile 1 | **argon2i (profile 1) is retained for backward compatibility.** argon2i is the older trade-time-for-side-channel-resistance variant, superseded by argon2id; it stays reachable only via `profile=1`, which is the right choice — do not delete it (old keys), but do not promote it either. |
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

Full suite: **159 passed** (138 before this audit + 21 added; the
remediation pass changed no wrapper code — libsodium already enforces the
exactly-16-byte salt and floors the costs — and only aligned the tests with
the engine's F-6 error contract). The new
`tests/test_audit_edges.py` covers key length/type boundaries, error
hygiene, no-truncation-on-bad-key, nonce freshness, tamper/wrong-key
detection (payload and header), `AuthenticationError` ↔ `CryptoError`
compatibility, KDF floors (ops/memlimit/algo/profile), the exactly-16-byte
salt property (F-1 immunity proof) and the empty-password refusal.

### 7. Prioritized recommendations

After the remediation pass, the remaining items in priority order:

1. **N-1** — surface the 512 MiB default KDF cost in the README for
   integrators (it is documented in [UPGRADING.md](UPGRADING.md) and in the
   table above).
2. **F-3** — plan the `allow_legacy=False` default after a rewrite pass
   (engine; F-5/F-6/F-8 are fixed in the engine).

### 8. Report history

| Version | Date | Auditor | Changes |
|---|---|---|---|
| 1.0 | 2026-12-12 | Vibe Code (`zai-glm-5-3-flash-vibe-free`, Mistral AI) | Initial full audit; 9 findings; 21 boundary tests added (`tests/test_audit_edges.py`) |
| 1.0 (updated in place) | 2026-12-12 | Vibe Code (`zai-glm-5-3-flash-vibe-free`, Mistral AI) | Remediation pass: no wrapper code change needed (libsodium-enforced exactly-16-byte salt and cost floors, F-1/F-2 immunity); wrapper tests aligned with the engine's F-6 error contract |

---
*End of report v1.0.*
