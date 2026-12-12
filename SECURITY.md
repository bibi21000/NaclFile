# Security Policy

## Cryptographic backend

This project depends on `PyNaCl` (bundled libsodium) and uses SecretBox
(XSalsa20-Poly1305) with a fresh 24-byte random nonce per chunk.

Password-based keys are derived with argon2. The **default profile costs
8 passes and 512 MiB of memory per `derive()` call**: do not expose
`derive()` at attacker-influenced frequency with the default profile — use
`profile=2` (3 passes, 256 MiB) or explicit lower limits. Profile 1
(argon2i) is legacy, kept only for the keys of the first releases.

libsodium enforces an exactly-16-byte salt and floors the cost parameters
(`ops >= 1`, `memlimit >= 8192`).

## Supported Versions

Use this section to tell people about which versions of your project are
currently being supported with security updates.

| Version | Supported          |
| ------- | ------------------ |
| 5.1.x   | :white_check_mark: |
| 5.0.x   | :x:                |
| 4.0.x   | :white_check_mark: |
| < 4.0   | :x:                |

## Reporting a Vulnerability

Use this section to tell people how to report a vulnerability.

Tell them where to go, how often they can expect to get an update on a
reported vulnerability, what to expect if the vulnerability is accepted or
declined, etc.
