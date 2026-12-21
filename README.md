[![CircleCI](https://dl.circleci.com/status-badge/img/gh/bibi21000/NaclFile/tree/main.svg?style=shield)](https://dl.circleci.com/status-badge/redirect/gh/bibi21000/NaclFile/tree/main)
[![CodeQL](https://github.com/bibi21000/NaclFile/actions/workflows/codeql.yml/badge.svg)](https://github.com/bibi21000/NaclFile/actions/workflows/codeql.yml)
[![codecov](https://codecov.io/gh/bibi21000/NaclFile/graph/badge.svg?token=4124GIOJAK)](https://codecov.io/gh/bibi21000/NaclFile)
![PyPI - Downloads](https://img.shields.io/pypi/dm/naclfile)

# NaclFile

A python xxxFile like (ie TarFile, GzipFile, BZ2File, pyzstd.ZstdFile, ...)
for encrypting files with PyNacl SecretBox.

This project is part of the CofferFile : https://github.com/bibi21000/CofferFile.

If you're looking for a more powerfull storage for your sensible datas,
look at PyCoffer : https://github.com/bibi21000/PyCoffer.

## Install

```
    pip install naclfile
```

## Create your encryption key

```
    from nacl import utils
    from nacl.secret import SecretBox

    key = utils.random(SecretBox.KEY_SIZE)
```
and store it in a safe place (disk, database, ...).

This key is essential to encrypt and decrypt data.
Losing this key means losing the data.

## "open" your encrypted files like normal files

Text files :

```
    from naclfile import open as nacl_open

    with nacl_open('test.nacl', mode='wt', secret_key=key, encoding="utf-8") as ff:
        ff.write(data)

    with nacl_open('test.nacl', "rt", secret_key=key, encoding="utf-8") as ff:
        data = ff.read()

    with nacl_open('test.nacl', mode='wt', secret_key=key, encoding="utf-8") as ff:
        ff.writelines(data)

    with nacl_open('test.nacl', "rt", secret_key=key, encoding="utf-8") as ff:
        data = ff.readlines()
```

Binary files :

```

    with nacl_open('test.nacl', mode='wb', secret_key=key) as ff:
        ff.write(data)

    with nacl_open('test.nacl', "rb", secret_key=key) as ff:
        data = ff.read()
```

## Crypt and compress ... for better performances.

Look at https://github.com/bibi21000/CofferFile/blob/main/BENCHMARK.md.

```
    from naclfile.zstd import open as nacl_open

    with nacl_open('test.nacz', mode='wb', secret_key=key) as ff:
        ff.write(data)

    with nacl_open('test.nacz', "rb", secret_key=key) as ff:
        data = ff.read()
```

## Crypt and compress your tar files

```
    from naclfile.tar import open as tar_open

    with tar_open('test.tarcz', mode='w', secret_key=key) as ff:
        ff.add(file1,'file1.data')
        ff.add(file2,'file2.data')

    with tar_open('test.tarcz', "r", secret_key=key) as ff:
        ff.extractall()
```

## Security

* Read [SECURITY.md](https://github.com/bibi21000/NaclFile/blob/main/SECURITY.md): how to report a vulnerability, what is protected and what is not.
* **Upgrading from 1.x**: 2.0 is a major release, the files it writes can not be read by 1.0.x
  ([UPGRADING.md](https://github.com/bibi21000/NaclFile/blob/main/UPGRADING.md)).
* Deriving a key from a password (`NaclCryptor.derive()`): the default profile (argon2id, 8 passes)
  allocates **512 MiB per call**. Do not call it at a frequency an attacker can influence (a login form,
  for example) without rate limiting, or pick a lighter profile. The salt and the profile are not stored
  in the encrypted file: keep them with your data. `derive()` only returns 32-byte keys (the size SecretBox
  needs) and takes a 16-byte salt.
* Opening a file you do not trust: pass `allow_legacy=False` (the default `True` still accepts the old, less
  protected formats: a valid legacy chunk can be replayed or spliced around a current stream), lower
  `max_chunk_size` (an encrypted chunk is 98 bytes bigger than its data: at least `chunk_size + 98`), and do
  not act on the data before the end of the file was read without error.
* Files written by 1.0.x (the 1.0.1 on PyPI included): their chunk headers are not authenticated and can be
  altered without the key when read with the default settings. Read them with `allow_legacy=False` and
  rewrite them with 2.x ([SECURITY.md](https://github.com/bibi21000/NaclFile/blob/main/SECURITY.md)).
* Writing: use a `with` block or call `close()`. A file dropped without it is closed by the garbage
  collector, in no fixed order: it may be left without its end-of-stream marker (and with the last data not
  written), and a reader then reports it as truncated.
* Requires `cofferfile` 2.0.2 or later (reading by small blocks, `permissions`, reserved header words).
* Extracting an untrusted tar archive needs a patched Python (3.9.23, 3.10.18, 3.11.13, 3.12.11,
  3.13.4 or later): the `tarfile` filters could be bypassed before (CVE-2025-4517 and related).

Look at documentation : https://bibi21000.github.io/NaclFile/
