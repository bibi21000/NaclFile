# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 2.0.x   | yes: security fixes are released as 2.0.y |
| < 2.0   | **no**: upgrade. The files written by 1.0.x stay readable, but read them with `allow_legacy=False` and rewrite them (see *Legacy files* below and [UPGRADING.md](https://github.com/bibi21000/NaclFile/blob/main/UPGRADING.md)) |

The engine must be `cofferfile` **2.0.2 or later**: 2.0.0 and 2.0.1 read by small blocks in a time quadratic in the size of the file, accept any `permissions` (`-1` creates a file with the mode `0o7777`) and do not refuse a modified reserved word of the chunk header.

## Reporting a vulnerability

**Please do not open a public issue** for a vulnerability.

Use the private reporting of GitHub: on the page of the repository, *Security* tab, then
*Report a vulnerability*, or directly
<https://github.com/bibi21000/NaclFile/security/advisories/new>.

Please give the version of the package and of Python, what you expected and what
happens, and a minimal reproduction (a file and the key to open it, when it is
about the format). Say whether it breaks confidentiality, integrity (a modified,
removed, reordered or replayed chunk read without error) or availability
(memory, disk, CPU).

This is a project maintained by one person, on a best-effort basis: expect an
acknowledgement within about a week and no fixed deadline for the fix. A confirmed
vulnerability is fixed in a new release, published with a GitHub security advisory
and an entry in [CHANGELOG.md](CHANGELOG.md); the reporter is credited unless they
prefer not to be.

## What is protected, and what is not

With the key, the library protects the **confidentiality and the integrity** of
the data, of the **order and number of the chunks**, of the **end of the stream**
(a truncated, reordered or spliced stream raises an error) and, since 2.0, of the
**chunk header** (cipher suite 1), **provided the file is opened with `allow_legacy=False`** (see *Legacy files* below). See [FORMAT.md](https://github.com/bibi21000/CofferFile/blob/main/FORMAT.md).

It does **not** protect:

* the metadata: the size of the file, the number of chunks and the moments at
  which they were written are visible to whoever holds the file;
* the key: how you store it, rotate it and erase it is up to you. The KDF
  (`derive()`) turns a password into a key, but its **salt and profile are not
  stored in the file**: keep them with your data;
* the identity of a file: a whole stream from another file encrypted with the same
  key can be inserted, replayed or swapped. Bind a name or a record id to the data
  yourself when it matters (see *Documented limits* in [FORMAT.md](https://github.com/bibi21000/CofferFile/blob/main/FORMAT.md));
* **the legacy formats, while `allow_legacy=True`** (the default): files written before cipher suite 1
  have no authenticated sequence number, stream identifier or end marker, so the guarantees on the
  order, the number and the end of the chunks above do not hold for them.
  * A valid legacy chunk encrypted with the same key can be replayed or spliced before or after a
    complete current stream; the attacker needs a valid legacy ciphertext under your key.
  * The header of the chunks of a file written by **1.0.x** (format 1, cipher suite 0) is not
    authenticated: anybody who can modify such a file can rewrite its chunks as legacy ones
    **without the key**, then drop, reorder, duplicate or cut chunks without any error (audit
    finding NACL-6-01, shown on a file written by the published 1.0.1). Read these files with
    `allow_legacy=False` and rewrite them.

  Files written by 2.0 are not affected;
* anything against someone who holds the key.

Things to do on your side:

* **Streaming.** Data is returned as it is decrypted, and the end-of-stream marker is
  only checked at the end. Do not act on what you read (extract, parse, execute,
  delete the source) before the end was reached without error, or call `verify()`
  first.
* **Legacy files.** `allow_legacy=True` is the default, so that files written by the first
  releases (format 0) stay readable. Files written by 1.0.x (format 1, cipher suite 0) are
  readable with `allow_legacy=False` too, and that is how to read them: it refuses the downgrade
  of finding NACL-6-01. To find the files to rewrite, without the key:
  `cofferfile.read_format_info(file)` has `info.has_legacy` (format 0) or `0 in info.suite_versions`
  (written by 1.0.x). Rewrite a 1.0.x file by reading it with `allow_legacy=False` and writing it
  again with 2.x; only a file of the first releases has to be read with the default
  `allow_legacy=True`. Once all your files are rewritten, use `allow_legacy=False` everywhere: a
  legacy chunk then raises `LegacyFormatError`.
* **Untrusted files.** A reader allocates a chunk *before* it can authenticate it.
  The default limit is 64 MiB; pass `max_chunk_size` (for example
  `max_chunk_size=1024 * 1024`) when you open files you do not trust and know the
  `chunk_size` they were written with: an encrypted chunk is **98 bytes bigger** than the data it
  holds, so the cap must be at least `chunk_size + 98`. Combine it with `allow_legacy=False`.
* **Close what you write.** Use a `with` block or call `close()`. A file dropped without it is
  closed by the garbage collector, in no fixed order: it may be left without its end-of-stream
  marker (and with the last data not written), and a reader then reports it as truncated (finding
  NACL-6-03).
* **tar archives.** `extract()` and `extractall()` use the `data` filter of
  `tarfile`, which was bypassable (CVE-2025-4517 and related CVEs) before Python
  3.9.23, 3.10.18, 3.11.13, 3.12.11 and 3.13.4. Run a patched Python when you
  extract an archive you do not fully trust. Where the interpreter has no extraction
  filter at all, `UnsafeExtractionError` is raised.
* **Permissions.** New files are created with mode 0600; `permissions` is `None` or an `int` from 0
  to `0o777` (`ValueError` otherwise); `atomic=True` writes a temporary file in the destination
  directory and renames it when the file is closed, and the umask applies to an explicit
  `permissions` as it does to a plain file.

The reports in [AUDITS.md](AUDITS.md) were produced with AI models: they record what
was checked and what was found, they are **not** the certification of an independent
audit.

## NaCl specifics

* The cipher is XSalsa20-Poly1305 (`SecretBox`) with a random 24-byte nonce per chunk. `SecretBox` has no
  associated data: the copy of the header (32 bytes) is put in the data, where the tag covers it. With the
  nonce, the tag and the 26 bytes of chunk header, an encrypted chunk is 98 bytes bigger than its data.
* **The default KDF costs 512 MiB of memory per call** (argon2id, 8 passes, profile 3).
  A program which calls `derive()` with a frequency an attacker can influence (a login
  form, for example) can be made to run out of memory. Pick profile 2 or explicit
  lower limits (`allow_weak=True` is only needed below 3 passes / 256 MiB) for such
  contexts, and rate-limit the calls.
* Profile 1 (argon2i) only exists to read the keys of the first releases: use the
  default profile for new data.
