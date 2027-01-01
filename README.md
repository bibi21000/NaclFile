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
    pip install "naclfile[zstd]"    # for naclfile.zstd and naclfile.tar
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
* **3.0 is a major release**: it needs Python 3.11+ and `cofferfile` 3, and the files it writes can not be
  read by 1.x or 2.x. Read [UPGRADING.md](https://github.com/bibi21000/NaclFile/blob/main/UPGRADING.md) first.
* Files written by 1.x and 2.x are read with the same keys. Files from before 1.0 are refused unless
  `allow_legacy=True`: use it only for files whose origin you trust.
* Files written by 1.0.x have unauthenticated chunk headers: convert them with `cofferf convert`.
* Opening a file you do not trust: lower `max_chunk_size`, and do not act on the data before the end
  of the file was read without error.
* Use `context=` to bind a file to its name, and `anchor=` to detect a replaced file or removed sessions.
* Writing: use a `with` block. A writer which failed or was not closed is never sealed.
* Appending chains the sessions; a second appender raises `BlockingIOError` (POSIX only).
* Tar mode `'a'` rewrites the archive (room for a second copy is needed).
* `close()` leaves the file object you passed in open.
* Writing through a symbolic link is refused, unless `nofollow=False` or `atomic=True`.
* Extracting an untrusted tar archive needs the latest patch release of a maintained Python.
* Deriving a key from a password (`NaclCryptor.derive()`): the default profile (argon2id, 8 passes)
  allocates **512 MiB per call**. Rate limit it if an attacker can trigger it. The salt and the profile
  are not stored in the file: keep them with your data.
* An encrypted chunk is 122 bytes bigger than its data: `max_chunk_size` must be at least `chunk_size + 122`.
* **Known issue**: see *Known issues* in SECURITY.md (interrupted `close()` in text mode).

Look at documentation : https://bibi21000.github.io/NaclFile/
