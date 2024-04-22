# Architecture

One Flask process and one folder. Everything follows from one assumption: an attacker can read and change that folder. So it holds no keys, and nothing in it is believed until its signature was checked.

## Overview

| Part | File | Job | Must not do |
|---|---|---|---|
| Keys | `securestore/keys.py` | Create, lock and unlock the key file | Know about stored files |
| Container | `securestore/container.py` | Turn a file into its stored form and back | Touch the disk |
| Storage | `securestore/storage.py` | Save, load and list containers | See keys or readable content |
| Web app | `securestore/app.py` | Forms, messages, downloads | Contain cryptography |

## The stored file

| Part | Length | Protected by |
|---|---|---|
| `SFS1` | 4 bytes | Signature and GCM tag |
| Length of the header | 4 bytes | Signature and GCM tag |
| Header: id, name, size, date, wrapped AES key, nonce | up to 16 KB of JSON | Signature and GCM tag |
| Encrypted content with its GCM tag | size of the file plus 16 bytes | Signature and GCM tag |
| RSA-PSS signature over the SHA-256 hash of everything above | 384 bytes | |

The file is named after its id, 32 random hexadecimal characters. The same id is in the signed header, and that is what stops two files from being swapped.

## The key file

A JSON file with a salt, a nonce and the locked part. The locked part holds two RSA-3072 private keys, encrypted with AES-256-GCM. Its key comes from the passphrase through scrypt with n = 2^17, r = 8, p = 1, which takes 128 MB of memory per try. These settings are fixed in the code for version 1. If they were read from the uploaded file, a prepared one could make the server use any amount of memory.

## Opening a file, step by step

```mermaid
sequenceDiagram
    participant U as User
    participant A as app.py
    participant K as keys.py
    participant C as container.py
    participant V as vault/
    U->>A: key file and passphrase
    A->>V: stored file with this id
    V-->>A: encrypted bytes
    A->>K: unlock the key file
    K-->>A: two private keys, in memory
    A->>C: unseal
    C->>C: check signature, then id, then decrypt
    C-->>A: name and content
    A-->>U: download
```

The order matters. The signature comes first, so no field of a forged file is used for decryption. Only the file list shows name, size and date unchecked, and says so. The public key for it is computed from the private key in the user's key file.

## Failures

| What fails | What the user sees | What the system does |
|---|---|---|
| Wrong passphrase | "Wrong passphrase, or the key file is damaged." | 400, nothing is decrypted |
| File changed, swapped, forged, or stored with another key | "This file was changed after it was stored, or it was stored with a different key file." | 409, no content is sent |
| Header is damaged | "Damaged file" in the list | The other files stay usable |
| Upload over 50 MB | "Files can have up to 50 MB." | 413, nothing is stored |
| Crash while saving | The file is not in the list | A `.part` file can remain. It is encrypted and never listed |

The second message names two causes, because a failed signature cannot tell them apart.

## Decisions

### No separate hash next to the file

A SHA-256 value that is encrypted and stored with the file is a common way to check integrity. Here the GCM tag already does that job. The hash is used where it adds something, as the value that is signed.

### One algorithm for the content

Some projects split a file and encrypt each part with another cipher. That adds code and keys, and a file is then only as safe as its weakest part. Blowfish, 3DES and IDEA also work on blocks of 64 bits, which is too small for large amounts of data.

### Encryption on the server, not in the browser

It keeps all the cryptography in about 220 lines of Python that can be tested. The price is the first limitation in the README. It stops being right as soon as the app runs on a computer that the user does not control.

## What would change at ten times the size

Memory breaks first. A file is held in memory completely, and a 50 MB file needs another 100 MB while it is stored and 150 MB while it is opened. Ten people at once would need more than a gigabyte. The way out is to encrypt in pieces, with the number of each piece and an end mark under protection. Otherwise pieces could be reordered or left out.
