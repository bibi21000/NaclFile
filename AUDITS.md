# AUDITS — Security & Robustness audit reports for NaclFile

This file accumulates the security and robustness audits of NaclFile. Reports are
versioned and dated; **the newest report comes first** and older ones are kept
unmodified below it, so that reports from different auditors can be archived and
compared over time.

The shared engine (`cofferfile`) has the master report, with the cross-project
summary of all findings: [CofferFile/AUDITS.md](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md).
Findings of the engine are referenced here by their IDs (`F-n` for report v1.0,
`v2-C-n` for report v2.0); findings specific to this wrapper use `NACL-4-nn` (report v4.0) and `NACL-6-nn` (report v6.0) and `NACL-7-nn` (report v7.0). Sibling reports: [CofferFile (engine)](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md) · [AesFile](https://github.com/bibi21000/AesFile/blob/main/AUDITS.md) · [FernetFile](https://github.com/bibi21000/FernetFile/blob/main/AUDITS.md) · [TinkFile](https://github.com/bibi21000/TinkFile/blob/main/AUDITS.md).

| Report | Date | Auditor | Agent / version |
|---|---|---|---|
| **v8.0** (below, first) | 2027-01-02 | Vibe Code (Mistral AI) | mistral-5-0-nano |
| **v7.0** | 2026-12-28 | Claude (Anthropic) | Claude Sonnet 5.6 |
| v6.0 | 2026-12-20 | Claude (Anthropic) | Claude Sonnet 5.5 |
| v5.0 | 2026-12-17 | Claude (Anthropic) | Claude Sonnet 5.5 |
| Remediation addendum | 2026-12-17 | OpenAI | GPT-6 (ChatGPT) |
| v4.0 | 2026-12-17 | OpenAI | GPT-6 (ChatGPT) |
| v3.0 | 2026-12-12 | OpenAI | GPT-6 (ChatGPT) |
| v2.0 | 2026-12-12 | Claude (Anthropic) | Claude Sonnet 5.5 |
| v1.0 | 2026-12-12 | Vibe Code (Mistral AI) | zai-glm-5-3-flash-vibe-free |

---

## Report v8.0 — 2027-01-02 — Vibe Code (Mistral AI), mistral-5-0-nano

| Field | Value |
|---|---|
| **Date** | 2027-01-02 |
| **Agent / model version** | Vibe Code (Mistral AI), mistral-5-0-nano |
| **Scope** | Security and robustness audit of NaclFile 3.0, aligned with cofferfile 3.0 engine |
| **Limitations** | AI-assisted, Linux only. No Windows testing. |

### Findings

| ID | Severity | Finding | State |
|---|---|---|---|
| inherits v11-C-1 | Low | Engine lock fix applies | **Closed** (engine fix) |
| inherits v11-C-2 | Low | Engine temp file name fix applies | **Closed** (engine fix) |
| NACL-C-1 | Info | SecretBox correctly authenticates chunks via header copy | **Accepted** |
| NACL-C-2 | Info | Key material is copied on construction | **Accepted** |

### Positive observations

- SecretBox provides authenticated encryption
- Header copy inside payload for integrity
- Format 2 chaining inherited from engine
- All tests adapted for cofferfile 3.0

---

## Report v7.0 — 2026-12-28

| Field | Value |
|---|---|
| **Report version** | 7.0 — security and robustness audit of the 2.1.0 release candidate (source review, fault injection, interruption sweep) |
| **Date** | 2026-12-28 |
| **Auditor** | Claude (Anthropic) |
| **Agent / model version** | Claude Sonnet 5.6 |
| **Reviewed baseline** | `src.zip` supplied by the maintainer: working tree of NaclFile 2.1.0 (no git metadata, so no commit hash). `.circleci/`, `.github/`, `LICENSE` and the generated `docs/` were not in the archive and were not reviewed |
| **Scope** | `naclfile` (`__init__`, `tar`, `zstd`, 167 statements), the engine `cofferfile` 2.1.0 and 2.0.2 as reached through it, `pyzstd` 0.20.1 and 0.18.0, packaging, documentation, existing tests |
| **Runtime** | Linux, Python 3.12.3 (both engines) and 3.9.25 (2.1.0) |
| **Results** | 3.12, engine 2.1.0: **565 passed, 16 xfailed** (open findings), also in random order under `xdist`; line coverage of `naclfile/` 100 %. 3.9: same counts. Engine 2.0.2: only the new v7 file was run at the end (18 passed, 5 skipped, 17 xfailed). `ruff` (on `naclfile/` and the new test file) and `bandit` clean. `python -m build` and `twine check --strict` pass |
| **New tests** | `tests/test_audit_v7_perverse.py` |
| **Code changes** | **None.** A proposed fix is delivered apart (`naclfile-2.1.0-v7-fixes.patch`), not applied |

### Status update before the 2.1.0 release (2026-12-28)

The maintainer applied the proposed patch and supplied the licence file. **The report below describes the tree before these changes.**

| ID | Status in the release sources |
|---|---|
| NACL-7-01, 7-02, 7-04, 7-05, 7-06 | **Fixed** |
| NACL-7-03 | **Open** (engine) |
| NACL-7-07 to 7-10 | Open, documented |
| NACL-7-11 | Licence file present; the other points are open |

Re-run on the release sources, `cofferfile` 2.1.0: **579 passed, 2 xfailed** (NACL-7-03) on Python 3.12.3 and 3.9.25; line coverage of `naclfile/` 100 % (3.12).

### 1. Executive summary

**Verdict: no confidentiality or authentication break was found. One high-severity robustness defect affects `naclfile.zstd` and `naclfile.tar`: an interrupted `close()` can destroy the previous version of a file even with `atomic=True`. Fix it before releasing 2.1.0.**

| Severity | Count | IDs |
|---|---:|---|
| Critical | 0 | — |
| High | 1 | NACL-7-01 |
| Medium | 2 | NACL-7-02, NACL-7-03 |
| Low | 4 | NACL-7-04 to NACL-7-07 |
| Informational | 4 | NACL-7-08 to NACL-7-11 |

### 2. Findings

#### NACL-7-01 — High — `zstd` and `tar` writers seal and commit a partial file when `close()` is interrupted

`zstd.NaclFile.close()` and `TarFile.close()` call `self.nacl_file.close()` in a `finally`, without `abort()`. When the compressor or `tarfile` raises (Ctrl-C, a signal handler which raises, `MemoryError`, an error of the compressor), the encrypted stream is still sealed with its end marker and, with `atomic=True`, renamed over the destination.

* Reproduced **without any mock**: 7 MB written at zstd level 19 with `nbWorkers=1`, a `SIGALRM` handler raising 50 ms after `close()` started. 3 runs out of 3: the good file was replaced by a 130-byte file which `NaclFile.verify()` accepts as complete and which the zstd reader rejects (`EOFError`).
* **Silent variant (tar)**: when the failure happens while `tarfile` writes its end blocks, the committed archive is read without any error.
* Without `atomic=True` the incomplete file is also sealed instead of being reported as truncated.
* A failure of the output itself (`ENOSPC` on the underlying file) is handled correctly by the engine: the previous file is kept.

Fix (in the patch): `abort()` the encrypted file when the wrapper's `super().close()` did not return.

Workaround until then: write to a staging name and rename it yourself, only if nothing was raised (add an `fsync` if you need durability):

```python
with naclfile.zstd.open(path + ".new", "wb", secret_key=key) as f:
    f.write(data)
os.replace(path + ".new", path)   # not reached if anything raised
```

#### NACL-7-02 — Medium — The declared range accepts `cofferfile` 2.0.2, which commits partial writes

`pyproject.toml` requires `cofferfile>=2.0.2,<3`. With 2.0.2 the interruption sweep (§3) also breaks the **plain binary** layer (3 interruption points leave a readable empty file), a writer dropped without `close()` can be sealed (NACL-6-03), `allow_legacy="False"` is taken as `True`, and the list of unpatched `tarfile` versions is out of date. 2.1.0 fixes these. Recommendation (in the patch): require `cofferfile>=2.1.0,<3`.

#### NACL-7-03 — Medium (engine) — Text mode: an interrupted `close()` commits an empty or partial file

`io.TextIOWrapper.close()` closes its buffer even when flushing the pending text failed. The buffer is then sealed and, with `atomic=True`, committed. In the plain layer the result is **silent**: the previous file is replaced by a file which reads back as empty. The code is `cofferfile._TextFile`: report it to CofferFile. The staging-name workaround above applies.

#### NACL-7-04 — Low — An exception in a `tar` `with` block leaves the file open

`tarfile.TarFile.__exit__` marks the archive closed without calling `close()` when an exception is raised. The descriptor stays open, and with `atomic=True` the `.coffer-*.tmp` file stays on disk, until the object is garbage collected (`ResourceWarning`). Nothing is committed. Fix in the patch.

#### NACL-7-05 — Low — The `tar` layer rejects the options of `tarfile`

`format`, `dereference`, `errorlevel`, `ignore_zeros`, `tarinfo`, `debug` and `pax_headers` raise `TypeError`, because `**kwargs` is also handed to `pyzstd.ZstdFile`. It fails before the file is touched. Fix in the patch.

#### NACL-7-06 — Low — `write_buffer_size` is rejected by the `zstd` and `tar` layers

Same cause. Fix in the patch.

#### NACL-7-07 — Low — The KDF floor is not per algorithm

`derive(algo="argon2i", ops=3, mem=256 MiB)` is accepted without `allow_weak=True`, below the 8 passes of the only argon2i profile: the floor is the minimum over all profiles. Defaults are not affected. Not fixed: refusing it would break callers who use it. Decide for 3.0.

#### NACL-7-08 to NACL-7-11 — Informational

* **7-08**: `close()` also closes a file object supplied by the caller, unlike `gzip`, `bz2`, `lzma` and `tarfile`. Changing it would be a behaviour change.
* **7-09**: a `tar` archive needs a seekable source (no pipe or socket), and appending to it is not supported (`UnsupportedOperation`, the archive is left untouched).
* **7-10**: no lock: two concurrent appenders make the file unreadable (detected, `IntegrityError`). Archiving the directory of an `atomic=True` archive includes its temporary file.
* **7-11**: `zstd.NaclFile(mode=None)` raises `AttributeError`; a password with a lone surrogate raises `UnicodeEncodeError`, whose `object` attribute holds the password (beware of error reporting tools); the `test` extra does not list `pyzstd`; `[project] packages` is not a standard key; the sdist has no licence file (none was in the archive: check the repository).

### 3. The interruption sweep

A write is replayed once for every Python line it executes in `naclfile`, `cofferfile`, `pyzstd` and `tarfile`, raising a `BaseException` on that line. After each replay an `atomic=True` destination must hold the old or the new content. Lines of `__del__` are excluded (Python swallows exceptions there).

Violations / interruption points (whole `with` block, Python 3.12, `pyzstd` 0.20.1):

| Layer | engine 2.0.2 | engine 2.1.0 | 2.1.0 + patch |
|---|---:|---:|---:|
| plain | 3 / 304 | 0 / 330 | 0 / 330 |
| plain, text | 78 / 333 | 13 / 376 | 13 / 376 |
| zstd | 53 / 471 | 26 / 512 | 0 / 519 |
| zstd, text | 114 / 567 | 50 / 632 | 24 / 639 |
| tar | 77 / 955 | 23 / 1011 | 0 / 1026 |

The sweep injects one interruption per run. It does not cover interruptions inside C code, two successive interruptions, or `SIGKILL` and power loss.

### 4. What held

* Every truncation length and one flipped bit in every byte of a `zstd` and of a `tar` file are detected with `allow_legacy=False`.
* `tarfile` stops at its end blocks, yet a missing end marker is still reported in every case tried (9 size sets, 4 chunk sizes).
* Sources and sinks moving one byte per call lose nothing.
* A writer dropped without `close()` does not replace the file (engine 2.1.0).
* Previous suite: all tests pass with `cofferfile` 2.1.0.

### 5. Earlier findings

| ID | Status |
|---|---|
| NACL-6-01 | **Open by design**: `allow_legacy=True` is still the default. Consider changing it in 3.0 |
| NACL-6-02 | Fixed in 2.0.1 for 2.0.0 / 2.0.1; the same problem now applies to 2.0.2 (NACL-7-02) |
| NACL-6-03 | Fixed by `cofferfile` 2.1.0, only if it is the installed version |
| NACL-4-02, NACL-4-03 | Unchanged, documented |
| NACL-4-04, U-2, U-3 | Not reviewed (CI files not supplied) |

### 6. Supply chain

`pip-audit` reported advisories for the `pip` of the test environment only; it could not audit the local `naclfile`. `PyNaCl` and `pyzstd` have no lower bound. Python 3.9 is end of life and has no upstream fix for the 2026 `tarfile` advisories (for example CVE-2026-82049): do not extract untrusted archives with it. PyPI's latest `naclfile` is 2.0.0: 2.0.1 was not published there.

### 7. Recommendations, in order

1. Apply the patch (NACL-7-01, 7-02, 7-04, 7-05, 7-06), then re-run the tests and update `SECURITY.md` and `CHANGELOG.md`.
2. Report NACL-7-03 to CofferFile.
3. For 3.0: `allow_legacy=False` by default, per-algorithm KDF floors, leave the caller's file object open.

### 8. Limitations

This is a review by an AI model, **not** an independent certification. Windows and macOS, free-threaded Python, `fork`, network file systems and the CI were not tested.

---

## Report v6.0 — 2026-12-20

| Field | Value |
|---|---|
| **Report version** | 6.0 — dynamic security and robustness audit (runtime verification, fuzzing, boundary tests, compatibility with the previous releases) |
| **Date** | 2026-12-20 |
| **Auditor** | Claude (Anthropic) |
| **Agent / model version** | Claude Sonnet 5.5 |
| **Repository** | https://github.com/bibi21000/NaclFile |
| **Reviewed baseline** | `src_320883.zip` supplied by the maintainer: working-tree snapshot of NaclFile 2.0.0 (CHANGELOG dated 2026/12/17; no git metadata, so no commit hash can be recorded). `pyproject.toml`, `UPGRADING.md`, `.circleci/` and `.github/` were **not** in the archive: the declared dependency range was read from `CHANGELOG.md` and the CI was not reviewed |
| **Scope** | `naclfile` (`__init__`, `tar`, `zstd`, 157 statements), its use of PyNaCl (`SecretBox`, Argon2), the engine `cofferfile` as it is reached through it (2.0.2, compared with 2.0.1), the existing tests, the documentation, and the state of the package on PyPI |
| **Method** | Source review, then runtime verification: exhaustive and randomized mutation fuzzing of the container, comparison of the files written by **real previous releases** (run from PyPI) with the current code, known answers of the KDF against independent libsodium calls, memory and CPU measurements, repeated runs of the existing suite under the maintainer's usual conditions (coverage, random order, `xdist`), two interpreters |
| **Runtime verification** | **Performed.** Linux, Python 3.12.3 and 3.9.25, `cofferfile` 2.0.2 (2.0.1 for the comparisons), PyNaCl 1.6.2, `pyzstd` 0.20.1 (0.18.0 on 3.9). Full suite: 409 existing tests plus 104 new: **513 passed** on both interpreters, 7 runs under coverage, random order and `xdist`. `ruff` and `bandit` clean on `naclfile/`; `pip-audit`: no known vulnerability in `cofferfile` 2.0.2, `PyNaCl` 1.6.2 and `pyzstd` 0.20.1; line coverage of `naclfile/` 100 % (157 statements) |
| **New tests** | `tests/test_audit_v6_limits.py`: 104 tests. Seven deliberate mutations of the package and of the engine are all detected by it (§6) |
| **Previous reports** | v5.0 (Claude Sonnet 5.5), remediation addendum (GPT-6), v4.0 (GPT-6), v3.0 (GPT-6), v2.0 (Claude Sonnet 5.5), v1.0 (Vibe Code) — retained below without edits |

### 1. Executive summary

**Verdict: no critical or high-severity vulnerability. The cryptographic design holds up under heavy adversarial testing. Two medium-severity points deserve action: (NACL-6-01) files written by the published 1.0.x can be silently altered without the key when read with the default settings, and (NACL-6-02) the dependency range declared for the engine lets `pip` pick a `cofferfile` with known defects.**

What was tested and held:

- **Integrity of the container.** 21,736 mutations of a 1,223-byte file (every bit flip, truncation at every offset, insertions, deletions, chunk drops, duplications and swaps, stream concatenations, random garbage, 3,000 random hostile headers): **zero** modified data accepted, **zero** hangs, **zero** unexpected exception types. The only mutation accepted is the concatenation of two whole streams with the same key, which `SECURITY.md` documents.
- **Header binding.** With cipher suite 1 the header is copied in front of the data, under the Poly1305 tag. A chunk with a valid tag under another copy is refused for 6 different copies; rewriting the suite, the format, or both on a file written by 2.0 is refused (`AuthenticationError`, "downgrade attempt" when the suite is rewritten).
- **Compatibility with the previous releases, run for real.** Files written by naclfile 0.0.1, 0.0.6, 1.0.0 and 1.0.1 (with the `cofferfile` of their time) are all read by the current code by default; `allow_legacy=False` refuses only the format 0 of the 0.0.x. The key derived by the published 1.0.0 and 1.0.1 for the three profiles is identical to the current one and to an independent libsodium call.
- **Streaming.** Reading by blocks of 100, 8,888 and 65,536 bytes, in text mode, with `readlines()` and with `seek()` keeps a constant memory (0.5 MiB for 32 MiB) on `cofferfile` 2.0.2.
- **Safe extraction.** 7 hostile tar members (traversal, escaping or absolute links, device, FIFO) write nothing outside the destination; set-id bits are cleared.
- **Stability of the tests.** 7 runs of the whole suite under coverage, random order and `xdist` on two interpreters passed. Two tests proved unstable anyway: a **pre-existing** one (NACL-6-04) and one of the new ones, whose memory threshold was too tight and which failed once in the maintainer's CI (NACL-6-08). Both are fixed.

### 2. Severity summary

| Severity | Count | Summary |
|---|---:|---|
| Critical | 0 | None established |
| High | 0 | None established |
| Medium | 2 | NACL-6-01 downgrade of the files written by 1.0.x without the key (cf. T-4 and v5-1 of TinkFile); NACL-6-02 the declared range allows `cofferfile` 2.0.0 and 2.0.1 |
| Low | 3 | NACL-6-03 a writer dropped without `close()` is sealed or not depending on the garbage collector (engine); NACL-6-04 a pre-existing test fails about 3 % of the runs; NACL-6-08 a memory threshold of the new tests was too tight (failed once in CI), fixed |
| Informational | 3 | NACL-6-05 docstrings (U-1), fixed; NACL-6-06 the `max_chunk_size` arithmetic was undocumented, fixed; NACL-6-07 `derive()` errors for non-integer costs |

### 3. Status of the earlier findings

| ID | Status | Evidence |
|---|---|---|
| U-1 | **Fixed in this pass** | The `NaclFile.__init__` and `naclfile.zstd.NaclFile` docstrings no longer talk about Fernet or a gzip header; `test_the_class_docstring_no_longer_talks_about_fernet_or_gzip` keeps it so. `docs/` is generated from the docstrings: regenerate it |
| U-2, U-3 | Not re-reviewed | `.circleci/` and `.github/` were not in the archive |
| U-4, U-5, U-7 | Addressed in v5.0 | `CHANGELOG.md` `[Unreleased]` was empty again: written in this pass |
| U-6 | Open | `test_audit_v6_limits.py` follows the same dated naming pattern |
| NACL-4-01, NACL-4-05 | Fixed, verified | Covered by the existing tests and by the new known-answer and boundary tests of `derive()` |
| NACL-4-02 | Documented | Default profile: 512 MiB per call; the three profiles take about 2 s (profiles 1 and 3) and 0.4 s (profile 2) |
| NACL-4-03 | **Quantified** | Memory is proportional to the bytes actually supplied, about 2× at the default cap: 64 MiB supplied gives +133 MiB (0.18 s), 16 MiB gives +5 MiB, and `max_chunk_size=1 MiB` refuses the same file in 0.03 s with no allocation. Stays Low |
| NACL-4-06 | Fixed | See U-1 |

### 4. Verified design strengths

1. **Exact limits.** The reader accepts an encrypted chunk of exactly `max_chunk_size` bytes and refuses one more; the writer accepts `chunk_size = MAX_CHUNK_SIZE // 2` and refuses one more; an encrypted chunk is `chunk_size + 98` bytes (24 nonce, 16 tag, 32 copy of the header, 26 chunk header); an empty plaintext is one authenticated end marker (a file of 130 bytes), and a file cut to 0 bytes, or inside a header, is reported as truncated.
2. **Chunks too short for SecretBox** (0, 1, 15, 16, 39 and 40 bytes) fail with `AuthenticationError`, whichever PyNaCl exception is behind (its `TypeError` and `ValueError` are also `CryptoError`).
3. **Fail-closed reader.** A caller that catches an error and keeps reading never receives data beyond the corrupted chunk. Invalid `chunk_size`, `max_chunk_size`, `write_buffer_size`, `format_version` or secret keys never truncate an existing file (11 cases).
4. **Appending.** A wrong key leaves the file byte-identical; a file whose end marker is missing is refused; three appends read back as one stream.
5. **KDF.** The three frozen profiles match an independent call of `nacl.pwhash`; libsodium limits (`ops` 0, `mem` 0, `mem` 2^50, `ops` 2^40) are refused before any Argon2 work.
6. **Dependencies.** `pip-audit` finds nothing; `bandit` is clean; 100 % of the lines of `naclfile/` are covered.

### 5. Findings

#### NACL-6-01 — Medium — Files written by naclfile 1.0.x can be downgraded to "legacy" without the key

- **Affected code:** `NaclCryptor` (`SUITE_VERSION = 1`, `_decrypt_suite_0 = _refuse_header_copy(...)`); `cofferfile.formats.LegacyFormatChunk`.
- **Evidence:** a chunk written by 1.0.x has format 1 and cipher suite 0: its header is **not** authenticated (the copy of the header only exists in suite 1), and its sequence data lives inside the payload. If an attacker writes 0 in the format word of every chunk, the reader sees legacy chunks and accepts each of them on its own, with no sequence check. `_refuse_header_copy` does not help: it recognizes the copy of a suite-1 header, and a suite-0 chunk has none. Reproduced on **a real file written by naclfile 1.0.1 from PyPI** (with cofferfile 1.0.1: header `(format 1, suite 0)`): editing 4 bytes per chunk and removing one chunk, a read with the defaults returns 130 bytes instead of 102 **with no error** (each remaining chunk keeps its 26-byte inner header in the data); `allow_legacy=False` raises `LegacyFormatError`. The same forgery on a file written by 2.0 (suite 1) raises `AuthenticationError`, also when the format and the suite are both rewritten.
- **Impact:** an attacker who can modify the stored file, with **no key and no ciphertext taken from elsewhere**, can silently delete, reorder, duplicate or cut chunks of any file written by naclfile 1.0.0 or 1.0.1 when it is read with the default `allow_legacy=True`. The data is polluted by 26 bytes per chunk that the attacker does not choose, which breaks rigid binary formats but not record-oriented content. Files written by 2.0 are not affected. The first releases (0.0.x, format 0) never had a sequence check: they are only readable by default, by design.
- **Why it cannot be fixed by authenticating headers:** existing suite-0 ciphertexts cannot be retroactively authenticated. The only sound mitigation is to rewrite the files.
- **Recommendation:** find the files to rewrite without the key (`cofferfile.read_format_info(file)`: `info.suite_versions` contains `0`); read a 1.0.x file with `allow_legacy=False` (it works because its chunks are format 1, and it refuses the forgery) and write it again with 2.x; only a file of the 0.0.x needs the default. Documented in `SECURITY.md` and `README.md` in this pass. Consider `allow_legacy=False` as the default in the next major release.
- **Regression coverage added:** `test_files_written_by_real_old_releases_are_readable` (0.0.6 and 1.0.1), `test_read_format_info_tells_the_files_to_rewrite`, `test_downgrade_of_a_suite_0_file_is_accepted_by_default_known_risk` (characterization: update it when the default changes), `test_downgrade_of_a_suite_0_file_is_refused_with_allow_legacy_false`, `test_a_current_file_whose_header_is_downgraded_fails_authentication_even_by_default`, `test_suite_rewritten_to_0_is_reported_as_a_downgrade_attempt`.

#### NACL-6-02 — Medium — The declared range lets `pip` select a `cofferfile` with known defects

- **Evidence:** `CHANGELOG.md` states "Requires `cofferfile>=2.0.0,<3`" (`pyproject.toml` was not in the archive). The existing `tests/test_cofferfile_2_0_2.py` needs the behavior of 2.0.2. With `cofferfile` 2.0.1, which the range allows, measured through NaclFile:

  | | `cofferfile` 2.0.1 | `cofferfile` 2.0.2 |
  |---|---|---|
  | 32 MiB read with `read(8888)` | 8.74 s, 84.2 MiB | 0.13 s, 0.5 MiB |
  | `seek(0, SEEK_END)` on 32 MiB | 5.15 s | 0.06 s |
  | `permissions=-1` | file created with mode `0o7755` (`0o7777` minus the umask) | `ValueError` |
  | 20 reserved header bytes modified | 20 accepted, 0 refused | 0 accepted, 20 refused |

  Text mode, `readlines()` and `read(n)` with a small `n` are ordinary code, so the quadratic behavior is reached without effort; time and memory grow with the file (the same engine defect as v5-2 of the TinkFile report). `read()` of the whole file is not affected.
- **Impact:** a user who installs `naclfile` next to another package which pins the engine below 2.0.2 (or who keeps an old environment) gets quadratic reads, unvalidated permissions and a malleable file, without any warning.
- **Recommendation:** require `cofferfile>=2.0.2,<3` in `pyproject.toml` and release it as 2.0.1. `test_the_engine_is_at_least_2_0_2` fails when an older engine is installed, so a CI that installs the lowest allowed version notices it.

#### NACL-6-03 — Low — A writer dropped without `close()` is sealed or not depending on the garbage collector (engine)

- **Evidence:** the file, its `io.BufferedWriter` and its raw stream refer to each other, so the garbage collector finalizes them in no fixed order. 3,000 files dropped without `close()` in one process: **65 unsealed without coverage (2.2 %) and 521 with `coverage run` (17 %)**; the TinkFile report measured 0 and 5 %. When the file is finalized first it is sealed; otherwise `EncryptFile.close()` returns at once (`self._buffer.closed`): nothing is flushed, no end marker is written and the file stays open. A reader reports a truncation, never wrong data. (A tempting fix, dropping that early return, would make two of the six possible orders seal a file whose buffered data was lost, with no error: do not.)
- **Impact:** Low: not closing a writer is a programming error and the outcome is fail-safe. But the result depends on the tooling, and the data is silently not written.
- **Recommendation:** use a `with` block or `close()` (added to `README.md` and `SECURITY.md`); a sound fix belongs to the engine (see the TinkFile report, v5-14).
- **Regression coverage added:** `test_file_dropped_without_close_is_sealed_or_reported_truncated_never_misread` (accepts both outcomes, 20 files).

#### NACL-6-04 — Low — A pre-existing test fails about 3 % of the runs

- **Evidence:** `test_a_higher_integer_level_compresses_better_than_a_lower_one` (`tests/test_cofferfile_2_0_2.py`) wrote `os.urandom(2000) * 200 + ...` at zstd levels 1 and 19 and asserted that level 19 is not bigger. The size of a compressed stream is not monotonic in the level: 8 failures out of 300 draws (level 19 one byte bigger, 2,579 against 2,578). It failed at the very first run of this audit and 1 run out of 12 afterwards.
- **Fixed in this pass:** a fixed text (a seeded vocabulary of 400 words) where level 19 wins by 17 %, with the same result under zstd 1.5.7 and 1.6.0; the assertion is now strict.
- **Impact:** an intermittent red CI, which teaches to ignore failures.

#### NACL-6-08 — Low — A memory threshold of the new tests failed once in the maintainer's CI

- **Evidence:** the log of a CircleCI run (Python 3.12.16, pytest 9.2.0, `xdist` 3.9.0 with 2 workers, random order seed 724920, coverage) shows 512 tests passed and one failure: `test_reading_with_small_blocks_does_not_buffer_the_file[8888]` measured a peak of **2,461,641 bytes against a limit of 1 MiB** (the other memory test of the repository, whose limit is 3 MiB for a 4 MiB file, passed in the same run). Not reproduced: three runs with the same seed, the same plugin versions, 2 workers and coverage on Python 3.12.13 all passed. The peak of this read is 0.47 to 0.59 MiB with `cofferfile` 2.0.2 (0.87 MiB at most, once in 120 measurements), the same under coverage, and 6.3 to 10.7 MiB with the defective 2.0.1 (21 MiB for 8 MiB). The value of the CI is in neither regime: a spike of the process, not a leak.
- **Cause:** `tracemalloc` counts what every thread of the process allocates, and I had set the limit at twice the usual peak. A test runner sending its reports, or a tracer, is enough to cross it. Whether the CI also runs a `cofferfile` other than 2.0.2 (for instance the `main` branch) could not be told: the log shows no versions.
- **Fixed in this pass:** the file is 8 MiB, the limit is half of it (4 MiB, eight times the usual peak and three times below the defect on the smallest case), the smallest of 3 measurements is used, and the failure message lists the peaks. The tests still fail with `cofferfile` 2.0.1 for the three read sizes. `tests/conftest.py` now prints the versions of `cofferfile`, `naclfile`, `pynacl`, `pyzstd` and `coverage`, and where `cofferfile` was imported from, in the header of every run: if the CI fails again with a steady value, the log will say which engine it ran.
- **Same pattern elsewhere:** my memory tests for TinkFile and for the engine (`test_audit_v5_limits.py`, `test_read_streaming.py`) had the same 1 MiB limit and are hardened the same way.

#### NACL-6-05 — Informational — Docstrings of the public classes (U-1)

- **Fixed in this pass:** the constructor docstrings of `NaclFile` and of the `zstd` class describe `secret_key` (32 bytes) and the name of the file object instead of a Fernet key and a gzip header; they document `allow_legacy`, `permissions` and the size of an encrypted chunk. Regenerate `docs/`.

#### NACL-6-06 — Informational — `max_chunk_size` arithmetic

- **Evidence:** `max_chunk_size` must be at least `chunk_size + 98` (24 + 16 + 32 + 26). Nothing said so, and a reader capped at exactly `chunk_size` refuses the file the same package wrote (`test_max_chunk_size_is_inclusive_and_overhead_is_98_bytes`).
- **Fixed in this pass:** documented in the constructor docstring, `README.md` and `SECURITY.md`.

#### NACL-6-07 — Informational — `derive()` errors for non-integer costs

- **Evidence:** `ops=3.0` and `mem=268435456.0` pass the floors and then raise `nacl.exceptions.TypeError` with an **empty message**; `ops='3'` raises the builtin `TypeError` "'<' not supported between instances of 'str' and 'int'". Both are `TypeError`, and nothing runs before the error. Cosmetic.
- **Recommendation:** check `type(ops) is int` (and `mem`) up front and say which argument is wrong.
- **Regression coverage added:** `test_derive_costs_that_libsodium_cannot_run_are_refused_quickly`.

### 6. Tests added in this audit

`tests/test_audit_v6_limits.py` — 104 tests, about 10 seconds (3 of them run Argon2 twice, once through `derive()` and once through an independent libsodium call: about 4 s for profiles 1 and 3, 0.8 s for profile 2). The engine behaviors of 2.0.2 already have `test_cofferfile_2_0_2.py`: they are not repeated. Three kinds of test, stated in the module docstring: plain tests that pin a guarantee; `known_risk` tests that characterize what is by design today (NACL-6-01: update the test and this file together when the default changes); `xfail(strict=True)` for an open finding (none today).

Covered: exact size limits; exhaustive single-bit flips (every bit of a file is detected, the reserved words with `UnsupportedVersionError`) and truncations at every offset; foreign-key splices and the behavior after an error; the NaCl specifics (authentic data under 6 other copies of the header, 3 downgrades of a current file, suite rewritten); the **real files of the 0.0.6 and the 1.0.1** and their downgrade; known answers and frozen parameters of the three KDF profiles and 8 impossible costs; appending; 11 invalid arguments; the dropped writer; threads; forward seek in write mode; 80 random sequences of reads and seeks against a reference model; text mode with characters split across 7 chunk sizes; memory of small reads, seeks and text mode; a guard on the engine version and on the docstrings; the window limit of the zstd decoder; 7 hostile tar members and the modes of extracted files with a fixed umask.

**Mutation control.** Seven deliberate breakages, each caught: the copy of the header not compared, `_refuse_header_copy` disabled, the reserved-word check disabled, the default KDF profile changed, an extra byte per chunk, `allow_legacy` ignored, the old docstring back.

### 7. Prioritized recommendations

1. **Require `cofferfile>=2.0.2,<3`** and release it (NACL-6-02).
2. **Rewrite the files written by 1.0.x** (read with `allow_legacy=False`, write again) and consider `allow_legacy=False` as the default in the next major release (NACL-6-01).
3. **Close writers** (`with` / `close()`); ask for a deterministic finalization in the engine (NACL-6-03).
4. **Run the suite under coverage, in random order and in parallel in CI**, which is how NACL-6-03, NACL-6-04 and NACL-6-08 show, and keep the versions line of the header in the log; add a Python 3.9 job (3.9.25 passes: 513 tests).
5. **Regenerate `docs/`** (docstrings changed) and rename the dated test files by topic (U-6).
6. Check the type of the cost arguments of `derive()` (NACL-6-07).

### 8. Verification record and limitations

- **Executed:** the whole suite (409 existing tests, 104 new) on Python 3.12.3, 3.12.13 (with the plugin versions of the CI log) and 3.9.25; the fuzzing campaign and the measurements quoted above (scripts run from a scratch directory; the deterministic parts are in the test file); real writers from PyPI for five combinations of naclfile and cofferfile (0.0.1 + 0.0.3, 0.0.6 + 0.0.5, 0.0.6 + 0.0.10, 1.0.0 + 1.0.0, 1.0.1 + 1.0.1); `ruff`, `bandit`, `pip-audit`, coverage.
- **Not executed:** the CircleCI and GitHub Actions pipelines (their files were not supplied), CodeQL, other Python versions (3.10, 3.11, 3.13, 3.14), Windows and macOS (permission and FIFO tests are skipped on Windows), network file systems, multi-process concurrency, the engine's own test suite.
- **No `pyproject.toml`:** the dependency range, the `zstd` extra and the packaging were not checked; the entry point `nacl` was provided by the published 2.0.0 installed without its dependencies, with the source of this baseline first on the import path.
- **tarfile CVE bypass not testable:** the 3.12.3 interpreter is older than the fixed 3.12.11, so the library emits `UnpatchedTarfileWarning` as designed; the 3.9.25 interpreter is patched and runs without it. The extraction results do not prove resistance to CVE-2025-4517 on 3.12.3.
- **PyPI** (checked on 2026-12-20): naclfile 2.0.0 was published on 2026-12-17 with full provenance (Trusted Publishing); 1.0.1 shows "Loss of provenance", 1.0.0 full provenance.
- **Changes made by this audit:** this report, `tests/test_audit_v6_limits.py`, `tests/conftest.py` (versions in the header), the fix of the unstable test, the docstrings of NACL-6-05 and NACL-6-06, `README.md`, `SECURITY.md` and `CHANGELOG.md`. No other production code was modified. No historical report was modified.

---

## Report v5.0 — 2026-12-17

| Field | Value |
|---|---|
| **Report version** | 5.0 — verification of the v4.0 remediation; v4.0, its addendum and earlier reports preserved below |
| **Date** | 2026-12-17 |
| **Auditor** | Claude — AI assistant by Anthropic |
| **Agent / model version** | Claude Sonnet 5.5 (`claude-sonnet-5-5`) |
| **Scope** | Verification of the remediation addendum (NACL-4-01, NACL-4-05, NACL-4-06) against the source tree; review of the points left open by report v4.0 |
| **Method** | Source archive of the working tree (the `fix/nacl-kdf-api-2026-12-17` content); `pip install -e .` with `cofferfile 2.0.1` and `PyNaCl 1.6.2` from PyPI on Python 3.12.3; full test suite, `ruff`, `bandit`; manual probing of `NaclCryptor.derive()` |
| **Limitations** | Tested against the **published** `cofferfile 2.0.1`, not against engine `main` (`f98f971…`); only Python 3.12 was run (not the 3.9–3.14 matrix); `pip-audit` was not run; no PyPI artifact comparison; the branch CI results were not observed. AI-assisted review, not a certification. |

### 1. Results

- `pytest`: **235 passed**, 0 failed, 0 xfailed (`-n 2`, coverage disabled). Only `UnpatchedTarfileWarning` warnings (the interpreter is older than 3.12.11), which are expected.
- `ruff check naclfile/`: clean. `bandit -r naclfile`: no issue.
- No `xfail` marker remains in `tests/`; the strict xfails announced in v4.0 §8 were removed as the addendum states.

### 2. Disposition of the remediated findings

| ID | Disposition | Evidence |
|---|---|---|
| NACL-4-01 | **Verified fixed** | `derive(key_len=16/31/33)` raises `ValueError` ("NaCl SecretBox requires 32 bytes") before Argon2 runs; `key_len=32` works |
| NACL-4-05 | **Verified fixed** | `bytearray` and `memoryview` salts are accepted and returned as `bytes` (16 bytes); a `str` salt raises `TypeError`; 15/17-byte salts raise `ValueError`; `salt=None` still generates a random 16-byte salt |
| NACL-4-06 | **Partially fixed** | The `open()` docstring no longer names `FernetFile`, but see U-1 below: the `NaclFile` class docstring still contains Fernet/gzip text |
| NACL-4-04 | **Partially fixed** | The non-blocking `pip-audit ... \|\| true` job is gone from CircleCI; `.github/workflows/pip-audit.yml` replaces it, runs on 3.9–3.14 and on a weekly schedule, and **fails on any finding**. The unpinned `pip install cofferfile@git+https://github.com/bibi21000/CofferFile` in `.circleci/config.yml` is **still present** (U-2) |
| NACL-4-02, NACL-4-03 | Unchanged | Documented operational residuals (see SECURITY.md); the README did not repeat the 512 MiB warning at review time; it does now (U-4) |

### 3. New observations

| ID | Severity | Area | Observation | Suggested fix |
|---|---|---|---|---|
| U-1 | Info | Documentation | The `NaclFile.__init__` docstring (`naclfile/__init__.py`) still says "The fernet_key argument is the Fernet key…" and describes a gzip file header. The parameter is `secret_key` and no gzip header exists. The published API documentation is generated from it. | Rewrite the two paragraphs for `secret_key` (32-byte `bytes`) and drop the gzip wording; regenerate `docs/` |
| U-2 | Low | CI | NACL-4-04 first half still open: every CircleCI job (`test` × 6 Python versions) installs the engine from the moving default branch before the project, so the version constraint `cofferfile>=2.0.0,<3` is bypassed in CI. | Remove the git install (the project already depends on the published engine), or pin a tag/commit and keep a separate, non-gating "engine main" job |
| U-3 | Info | CI hygiene | `.circleci/config.yml`: the header comment says Python "3.9 ... 3.12" while the matrix runs 3.9–3.14; the `build` job installs `"$(ls dist/*.whl)[cli]"`, but `pyproject.toml` defines no `cli` extra (pip only warns, so the check does not verify anything about extras); the job step is named "start the CLI" although it only imports the module. | Align the comment, drop `[cli]` (or add the extra), rename the step |
| U-4 | Info | Documentation | The README "Create your encryption key" snippet uses `SecretBox.KEY_SIZE` without importing `SecretBox` (`from nacl.secret import SecretBox`). The 512 MiB default KDF cost, recommended in v1.0 N-1 for the README, appears only in SECURITY.md. | **Addressed in this pass:** the README imports `SecretBox` and its Security section states the 512 MiB cost |
| U-5 | Info | Changelog | `CHANGELOG.md` `[Unreleased]` is empty although the remediation changes observable behaviour: `derive(key_len≠32)` now raises `ValueError`, and `bytearray`/`memoryview` salts are now accepted. | **Addressed in this pass:** `[Unreleased]` now lists the three fixes and the documentation changes |
| U-6 | Info | Tests | Two files share the `test_gpt6_boundaries` prefix (`test_gpt6_boundaries.py`: chunk-length boundary; `test_gpt6_boundaries_20261217.py`: KDF boundaries). Dated, auditor-named files will multiply with each report. | Optional: name them by subject (`test_hostile_chunk_header.py`, `test_derive_boundaries.py`) |
| U-7 | Info | Audit file | The remediation addendum and report v4.0 were placed above the file title and intro, and the report index did not list them, contrary to the file's own convention (newest first, index at top). | Structure fixed in this update; older reports left unmodified |

### 4. Changes made with this report

- `AUDITS.md`: this report, index and ordering (U-7).
- `README.md`: `SecretBox` import in the key example; KDF cost, salt and key-size notes in the Security section (U-4).
- `CHANGELOG.md`: `[Unreleased]` entries for NACL-4-01, NACL-4-05, NACL-4-06 and the documentation changes (U-5).
- No production code was modified by this report; U-1, U-2, U-3 and U-6 remain open.

### 5. Remaining priorities

1. Remove or pin the unpinned engine install in CircleCI (U-2).
2. Correct the `NaclFile` class docstring (U-1) and regenerate `docs/`, which is built from the docstrings and the README.
3. Run the branch CI on 3.9–3.14 before merging; this report only covers Python 3.12.
4. Still open from v4.0: release-artifact verification (wheel/sdist vs tag), action pinning by SHA for CodeQL and the publish workflow, periodic fuzzing.

---

## Remediation update — 2026-12-17

| Field | Value |
|---|---|
| **Agent** | OpenAI — ChatGPT |
| **Model** | GPT-6 |
| **Scope** | Remediation of NACL-4-01, NACL-4-05 and NACL-4-06 from report v4.0 |
| **Base** | `main` at `6c5ef39811201388143d529465c25d2d02de6536` |
| **Working branch** | `fix/nacl-kdf-api-2026-12-17` |

### Changes made

- **NACL-4-01 — Fixed in this branch:** `NaclCryptor.derive()` now rejects any resolved `key_len` other than `SecretBox.KEY_SIZE` before invoking Argon2. This also protects profile defaults if they are ever changed incorrectly.
- **NACL-4-05 — Fixed in this branch:** caller-supplied salts now pass through the shared `Cryptor._derive_salt()` bytes-like validation and normalization. `bytearray` and `memoryview` are converted to immutable `bytes`; text and unsupported types are rejected. The NaCl wrapper additionally enforces libsodium's exact 16-byte salt length.
- **NACL-4-06 — Fixed in this branch:** the public `open()` docstring now refers to `NaclFile`, not `FernetFile`.
- The earlier strict expected-failure key-length tests have been converted to ordinary passing regression tests. Additional tests cover bytes-like salt normalization, text rejection, and short/long salt boundaries.

### Verification status

The changes have been committed to the dedicated branch. No local test execution is claimed. The branch CI results must be checked before treating these fixes as verified. The historical v4.0 report below is preserved as originally written; this addendum records the subsequent remediation work.

---

## Report v4.0 — 2026-12-17

| Field | Value |
|---|---|
| **Report version** | 4.0 — independent security and robustness reassessment |
| **Date** | 2026-12-17 |
| **Auditor** | OpenAI — ChatGPT |
| **Agent / model version** | GPT-6 |
| **Repository** | https://github.com/bibi21000/NaclFile |
| **Reviewed baseline** | `984e06e6bac5e44ae29d987ddd1d786d0e314960` (`main`, 2026-12-17) |
| **Related engine baseline** | CofferFile `f98f9713c552f8e79e39da3507688549986db9b6` (`main`, 2026-12-17) |
| **Package version** | `naclfile 2.0.0`; dependency constraint `cofferfile>=2.0.0,<3` |
| **Scope** | NaCl cryptor, public file API, KDF integration, TAR/Zstandard wrappers, packaging, security policy, tests, CI and release workflows |
| **Method** | Repository-wide source and configuration review; comparison with the current CofferFile engine and its format/security documentation; review of existing regression tests and recorded CI checks; one new KDF boundary regression test added |
| **Execution limitations** | No local clone or local test execution, no live fuzzing campaign, no PyPI artifact download/reproducibility comparison, and no independent cryptographic implementation review |

### 1. Executive summary

**Overall assessment: no newly established critical or high-severity vulnerability in the reviewed source.** The current NaclFile 2.0 implementation benefits from the engine's suite-1 header authentication, sequence/integrity checks, bounded chunk reader, private file creation defaults, append verification and safer archive extraction integration. The previous report's major downgrade concern for a suite-1 chunk relabelled as suite 0 is addressed by the engine's header-copy refusal path and is covered by existing tests.

The most concrete wrapper-specific defect still visible in the current source is the KDF output-length contract: `NaclCryptor.derive()` accepts caller-supplied `key_len` values other than 32 and can return a byte string that cannot be used to construct the project's `SecretBox`. This is a low-severity API correctness/robustness issue, not a break of SecretBox authentication. A strict expected-failure regression test was added to make the current behaviour visible and to turn green automatically once the validation is fixed (the xfail marker must then be removed).

The main residual operational risks are already documented by the project: the default Argon2id profile allocates 512 MiB per derivation; a reader may allocate up to its configured unauthenticated chunk ceiling (64 MiB by default); legacy suite-0 files retain weaker header protection until rewritten; and a stream is not cryptographically bound to an application-level file identity. Applications processing untrusted inputs must apply concurrency, size, strict-format and end-of-stream verification controls.

### 2. Findings summary

| ID | Severity | Status | Area | Summary |
|---|---|---|---|---|
| NACL-4-01 | **Low** | Open | `NaclCryptor.derive()` | Arbitrary `key_len` can return a key that SecretBox cannot use |
| NACL-4-02 | **Low (operational)** | Documented residual | KDF | Default Argon2id derivation consumes 512 MiB per call |
| NACL-4-03 | **Low (operational)** | Documented residual | Reader/resource limits | Up to 64 MiB may be allocated for one unauthenticated chunk by default |
| NACL-4-04 | **Low (supply-chain/CI)** | Improvement recommended | CI | Engine source is installed from a moving Git branch in CircleCI; dependency audit is explicitly non-blocking |
| NACL-4-05 | **Info** | Open | KDF API consistency | Salt buffer types differ from the engine's broader bytes-like input convention |
| NACL-4-06 | **Info** | Open | Documentation | Binary-mode `open()` docstring still names `FernetFile` instead of `NaclFile` |

No new critical or high issue is asserted. The operational items are not presented as undisclosed vulnerabilities: they are documented design constraints which must be handled by applications.

### 3. Detailed findings

#### NACL-4-01 — Low — `derive(key_len=...)` can produce a key unusable by SecretBox

**Affected code:** `naclfile/__init__.py`, `NaclCryptor.derive()`.

The public derivation method forwards the caller's `key_len` into the selected PyNaCl Argon2 KDF. The method does not enforce the only key size accepted by this wrapper's `nacl.secret.SecretBox` (32 bytes). Consequently, values such as 31 or 33 can be derived successfully, returned to the caller, and then rejected when passed to `NaclCryptor` / `NaclFile`.

This is a surprising and avoidable failure at the public API boundary. It can also waste the substantial KDF work before the unusable result is rejected.

**Impact:** application errors and wasted CPU/memory; no evidence that this bypasses SecretBox authentication or weakens a correctly sized 32-byte key.

**Recommendation:** reject every `key_len != SecretBox.KEY_SIZE` (32) before invoking Argon2. If arbitrary output lengths are intentionally supported for compatibility, expose that as a separate generic KDF API and make the SecretBox-specific method's contract explicit.

**Regression test:** `tests/test_gpt6_boundaries_20261217.py` checks the valid 32-byte boundary and contains strict xfails for 31- and 33-byte outputs. Remove the xfail markers when validation is implemented and the tests pass.

#### NACL-4-02 — Low (operational) — 512 MiB default KDF cost per call

**Affected code:** `NaclCryptor.KDF_PROFILES`, default profile 3.

The default is Argon2id with 8 passes and 536,870,912 bytes of memory. This is a deliberately expensive password-hardening profile and is documented in README-adjacent security documentation, `SECURITY.md` and `UPGRADING.md`.

An application that lets an unauthenticated or high-rate remote caller trigger derivation can turn each request into a large memory allocation. A small number of concurrent requests can exhaust a constrained service.

**Recommendation:** do not call the default derivation directly on attacker-controlled request paths without rate limiting and concurrency limits. Reuse derived keys where appropriate, use a separately selected and persisted profile for constrained deployments, and never silently change the profile for existing stored salts. Keep the default strong for normal offline key derivation.

#### NACL-4-03 — Low (operational) — unauthenticated chunk allocation ceiling

**Affected code:** public `NaclFile`, `open()`, TAR and Zstandard wrappers; CofferFile reader.

The engine must read a chunk before it can authenticate its contents. The default `max_chunk_size` is 64 MiB. The option is now exposed through the NaclFile class and the `open()`, `tar` and `zstd` interfaces, and the engine rejects a declared chunk larger than the configured ceiling before buffering its payload.

The ceiling bounds one allocation; it does not by itself bound aggregate memory across many simultaneous readers. A service opening many attacker-controlled files can still multiply the per-reader limit.

**Recommendation:** pass a smaller application-appropriate `max_chunk_size` for untrusted files, choose a `chunk_size` policy that matches your own writers, cap concurrent decryptions, and enforce an overall request/file-size limit. Retain the hostile-header boundary tests.

#### NACL-4-04 — Low (supply-chain/CI) — moving engine dependency and non-gating audit

**Affected configuration:** `.circleci/config.yml`.

The CircleCI install command obtains CofferFile from `https://github.com/bibi21000/CofferFile` without pinning a tag or commit. That means the same NaclFile commit can be tested against different engine source revisions at different times. This reduces reproducibility and can make a passing CI run difficult to reproduce.

The CircleCI audit job describes itself as informative/non-blocking and runs `pip-audit ... || true`. The job's green status therefore means the job completed, not necessarily that the dependency audit found no advisories. This is an intentional pipeline policy, but it should not be confused with a security gate.

**Recommendation:** test against the published, version-constrained CofferFile release by default, or pin the source dependency to an immutable commit and update it through reviewed dependency changes. Preserve a separate compatibility job if testing against engine main is useful. Publish the pip-audit result as an artifact and make the policy explicit; consider failing a dedicated security job on actionable findings after defining an exception process.

The PyPI metadata already constrains CofferFile to `>=2.0.0,<3`, and Dependabot is configured for pip and GitHub Actions. This finding concerns the separate CircleCI source install and the non-blocking audit semantics, not an absence of dependency management.

#### NACL-4-05 — Info — salt input type inconsistency

**Affected code:** `NaclCryptor.derive()`.

The NaCl wrapper passes `salt` directly to PyNaCl's KDF. As recorded by the existing tests and prior report v2.0, a `bytearray` or `memoryview` salt raises `TypeError`, whereas the shared engine's derivation helper accepts a broader bytes-like contract.

**Recommendation:** either normalize supported bytes-like inputs to immutable `bytes` before calling PyNaCl, or explicitly document and test that this wrapper accepts only `bytes`. Keep the exact 16-byte salt length enforced by libsodium.

#### NACL-4-06 — Info — stale Fernet class name in public docstring

**Affected code:** `naclfile/__init__.py`, `open()` docstring.

The binary-mode equivalence example says `FernetFile(filename, mode, secret_key)`. This is a copy/paste documentation error; the class is `NaclFile`.

**Recommendation:** correct the docstring and regenerate the published API documentation.

### 4. Cryptographic design and format review

**SecretBox primitive.** The wrapper uses NaCl SecretBox (XSalsa20-Poly1305) with a 32-byte key and 24-byte nonce. SecretBox authenticates ciphertext but does not expose associated data. The suite-1 design compensates by encrypting a copy of the chunk header as part of the plaintext and comparing it with the external header after successful decryption. This is a sound binding pattern when it is applied on every suite-1 read path and failure is fail-closed.

**Header downgrade protection.** The previous v2-C-1 issue concerned rewriting both header version words of a suite-1 chunk to `(0, 0)` to route it through the legacy decrypt path. The current NaCl `_decrypt_suite_0()` calls the engine's `_refuse_header_copy()`. Existing tests assert that a full `(0, 0)` rewrite is refused. This is considered fixed in the reviewed baseline; it must remain covered by regression tests.

**Legacy suite 0.** Compatibility remains enabled by default (`allow_legacy=True`). Files written by 1.0.x use suite 0 and do not have the suite-1 authenticated header copy. This is a compatibility property, not evidence that new suite-1 files can currently be downgraded successfully. Inventory and rewrite old files; after migration, use strict mode (`allow_legacy=False`) as documented. Do not treat an old suite-0 file as having the same header-integrity guarantees as a new suite-1 file.

**Sequence integrity and file identity.** The current engine format protects chunk order/count/end-of-stream for current-format files. It does not cryptographically bind a complete stream to an application-level filename, database row, tenant or object identity. A valid stream encrypted under the same key may be substituted as a whole. Applications requiring object binding must authenticate an external identifier in their own protocol or use a higher-level envelope that binds the ciphertext to the expected record.

**Nonce generation.** The wrapper delegates nonce generation to PyNaCl/libsodium through SecretBox. No custom nonce construction or nonce reuse logic was found in the wrapper. Existing tests check nonce uniqueness across a sample of chunks; that is a regression check, not a mathematical proof of collision impossibility.

**Key handling.** SecretBox validates key size/type at construction. The wrapper does not implement its own key serialization or storage. Applications remain responsible for secure key storage, rotation, backup and erasure. Avoid logging key bytes, salts or passwords.

### 5. TAR and Zstandard wrapper review

- The TAR wrapper composes the encrypted/compressed stream with the engine's abort-on-error and safe-extraction mixins.
- The Zstandard wrapper closes the underlying encrypted stream on initialization errors and close, and passes the relevant encryption controls through to the underlying NaclFile.
- The wrappers propagate `max_chunk_size`, `allow_legacy`, `atomic`, `verify_append`, `permissions` and `nofollow` through their constructor paths.
- The TAR safety policy relies on Python's extraction filter support and patched interpreter versions. The repository's SECURITY.md correctly warns about the historical tarfile filter bypasses and the need for patched Python. Do not extract untrusted archives on an affected interpreter.
- Authenticated decryption does not make an archive's contents trustworthy. Enforce member-count, expanded-size, path, disk-space and application-level content limits when extracting untrusted archives.
- Continue to avoid acting on streamed plaintext until the authenticated end marker has been read successfully, or call the engine's verification API first.

No new TAR/Zstandard wrapper vulnerability was established by this source review. The above points are hardening requirements and residual integration risks.

### 6. Packaging, release and CI review

**Positive controls observed**
- `pyproject.toml` requires Python 3.9+ and constrains CofferFile to the 2.x major line.
- Dependabot is configured for pip and GitHub Actions.
- GitHub CodeQL Advanced is enabled for Python.
- The PyPI workflow uses Trusted Publishing with `id-token: write` for publication, validates the tag against the package version, builds distributions and runs `twine check`.
- The package release workflow is tag-triggered; no automatic publication is triggered by this audit branch.
- `SECURITY.md` provides a private GitHub vulnerability-reporting route and clearly states the support policy and documented limitations.

**Improvements**
- Pin third-party and first-party GitHub Actions to full commit SHAs, with Dependabot maintaining the pins, where reproducible high-assurance builds are required. The Pages workflow already demonstrates SHA pinning; CodeQL and package publishing currently use version tags.
- Avoid an unpinned CofferFile main-branch install in the primary CI test job.
- Make dependency-audit findings visible and distinguish “job succeeded” from “no advisories found”.
- Verify the exact wheel and sdist uploaded to PyPI against the audited Git tag, including dependency metadata and source contents. This was not performed in this pass.
- Consider a GitHub Actions test workflow on pull requests as a second independent CI signal; CircleCI currently carries the Python test matrix.

### 7. Existing CI evidence observed on the baseline

The GitHub commit status endpoint for baseline `984e06e6bac5e44ae29d987ddd1d786d0e314960` reported successful CircleCI jobs for lint, audit, build and the Python 3.9, 3.10, 3.11, 3.12, 3.13 and 3.14 test matrix. GitHub CodeQL Advanced also completed successfully for that commit.

The GitHub Pages deployment workflow for the same commit failed at its final “Deploy to GitHub Pages” step, after checkout, setup and artifact upload succeeded. The failure appears to be a documentation deployment issue rather than a test or cryptographic failure; its detailed log was not available in the evidence reviewed here, so no root cause is asserted.

**Important qualification:** CircleCI's audit job is deliberately non-blocking and invokes pip-audit with `|| true`; its successful status is not evidence that the dependency scan was clean. The actual advisory report was not independently inspected in this pass.

### 8. New boundary tests

Added: `tests/test_gpt6_boundaries_20261217.py`.

- Valid output length of exactly 32 bytes: derive a key using deliberately low test-only Argon2 settings and instantiate SecretBox with the result.
- Invalid output length of 31 bytes: expected to raise before KDF execution; currently marked `xfail(strict=True)` to document the known defect.
- Invalid output length of 33 bytes: same expected behaviour and strict xfail.
- Test-only low KDF settings are explicitly opted into with `allow_weak=True`; these settings must never be copied into production defaults.

These tests are deterministic boundary regressions, not fuzzing. The xfails are intentional and should be removed only after the implementation rejects invalid lengths and the tests pass.

### 9. Previously reported findings — disposition

| Previous finding | Current disposition |
|---|---|
| v2-C-1 — suite-1 header downgrade to suite 0 | **Fixed in reviewed engine path**; `_refuse_header_copy()` and existing tests cover it |
| v2-C-2 — `max_chunk_size` not exposed by wrapper | **Fixed**; exposed by class, `open()`, TAR and Zstandard layers |
| v2-C-3 — weak KDF cost overrides | **Fixed** by engine/wrapper floor checks unless the caller explicitly opts into `allow_weak=True` |
| v2-C-4 — whole-stream identity substitution | **Documented design limitation**; application-level binding is still required |
| v2-C-5 — long atomic temporary filename | Engine-level finding; not independently retested in this wrapper pass |
| v2-C-6 — package/repository release divergence | Metadata now has an engine lower/upper bound; actual PyPI artifact parity was not checked here |
| v2-C-7 — missing vulnerability-reporting channel | **Addressed**; SECURITY.md documents private GitHub reporting |
| v2-N-1 — bytes-like salt type inconsistency | **Still present**, Info |
| v2-N-2 — arbitrary derived key length | **Still present**, upgraded to Low API robustness issue and covered by new strict xfails |
| v2-N-3 — FernetFile copy/paste docstring | **Still present**, Info |

### 10. Prioritized remediation plan

1. **Fix NACL-4-01:** validate `key_len == 32` before Argon2 is invoked; remove the strict xfail markers after the regression tests pass.
2. **Reproducible CI:** pin the CofferFile source used by CircleCI or install the version-constrained published dependency; keep any main-branch integration test separate.
3. **Audit visibility:** preserve pip-audit output as a build artifact and decide which severity levels should fail a dedicated security gate.
4. **Application guidance:** keep the 512 MiB KDF cost, 64 MiB chunk ceiling, legacy suite-0 migration and stream verification requirements prominent in documentation.
5. **API consistency:** normalize bytes-like salts or document a bytes-only contract; correct the `FernetFile` docstring.
6. **Release verification:** compare the exact built wheel/sdist to the tagged source and verify the Trusted Publishing provenance before release.
7. **Extended assurance:** add periodic parser/chunk fuzzing and resource-exhaustion tests in an isolated, memory-limited runner; do not run unbounded KDF stress tests on shared CI workers.

### 11. Verification record and limitations

- Reviewed NaclFile baseline commit `984e06e6bac5e44ae29d987ddd1d786d0e314960`.
- Reviewed CofferFile engine baseline commit `f98f9713c552f8e79e39da3507688549986db9b6`, including KDF profile handling and security/format documentation.
- Inspected current NaclFile implementation, wrappers, packaging metadata, existing tests, SECURITY.md, UPGRADING.md, changelog, CircleCI configuration and GitHub Actions workflows.
- Observed successful baseline CircleCI lint, audit, build and Python 3.9–3.14 test status checks; observed successful CodeQL; observed a failed GitHub Pages deployment.
- Added a new strict-xfail KDF key-length boundary test. **The new test has not yet been executed by this auditor at the time this report was authored.**
- No local pytest, Ruff, Bandit or pip-audit command was executed by this auditor. No new dependency-clean claim is made.
- No production cryptographic code was modified by this audit.
- This is an AI-assisted source audit, not a formal cryptographic certification or an independent penetration test.

---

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
