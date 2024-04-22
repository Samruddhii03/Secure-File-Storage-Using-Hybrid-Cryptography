<div align="center">

# Secure File Storage

**Encrypted file storage that notices when a stored file was changed, swapped or forged.**

![Python](https://img.shields.io/badge/Python-3.11-3776AB)
![Flask](https://img.shields.io/badge/Flask-3.1.3-000000)
![cryptography](https://img.shields.io/badge/cryptography-51.0.1-2f6f4f)
![Licence](https://img.shields.io/badge/licence-MIT-lightgrey)

[Quick start](#quick-start) · [What an attacker can do](#what-an-attacker-can-do) · [Architecture](#architecture) · [Limitations](#limitations)

</div>

---

## Overview

A file kept on a server can be read by whoever gets into that server, and changed without the owner noticing. This app encrypts files before they are saved, with hybrid cryptography: AES for the file, because it is fast on data of any size, and RSA for the short AES key, so that only the owner's private key gets it back. The keys are in a key file that stays with the user. The storage folder contains none, not even a public one.

Encryption alone turned out not to be enough. I attacked my own stored files, and a forged one opened without a warning, although AES-GCM and RSA were both used correctly. That is why every file is also signed.

![The file list after storing three files](docs/images/files.png)

> [!NOTE]
> This is a prototype for learning, made to run on your own computer. Nobody has reviewed its cryptography independently, so do not trust it with files that matter.

## Features

| Feature | What it does | Notes |
|---|---|---|
| Key file | Creates two RSA key pairs and locks them with your passphrase | No reset if you lose it |
| Store | Encrypts and signs any type of file | Up to 50 MB |
| Open | Checks the signature first, then decrypts and downloads | A refused file is not opened, not even partly |
| File list | Shows name, size and date of each stored file | Works without a key, so these three are not secret |

## What an attacker can do

The attacker here can read and change the whole storage folder, and knows the owner's public key, but has neither the key file nor the passphrase. `scripts/attack_test.py` tries seven attacks, with more protection each time:

| Attack | Encryption only (AES-CTR and RSA) | With GCM tag | With tag and signature |
|---|---|---|---|
| Change one byte of the content | opened | refused | refused |
| Change the name of the file | opened | refused | refused |
| Cut off the end | opened | refused | refused |
| Swap two of the user's files | opened | opened | refused |
| Replace the file with a forged one | opened | opened | refused |
| Open it with another key | refused | refused | refused |
| Open the key file with a wrong passphrase | refused | refused | refused |

Source: [`results/attacks.json`](results/attacks.json), which also has what the user would have seen.

With encryption only, one changed byte turned "Salary for March: 50000 rupees" into "90000 rupees", without any key. The GCM tag stops that. It does not stop the forged file, because a public key is public: anyone can encrypt a new file for the owner, and it has a valid tag. The signature closes this gap, and comparing the id inside the file with the one that was asked for stops the swap.

Seven attacks are not all attacks. The [limitations](#limitations) name some that work.

## Hybrid against RSA alone

| File | Hybrid: encrypt | Hybrid: decrypt | RSA alone: encrypt | RSA alone: decrypt |
|---|---|---|---|---|
| 1 KB | 2.61 ms | 2.54 ms | 0.32 ms | 10.21 ms |
| 10 KB | 2.50 ms | 2.51 ms | 2.19 ms | 103.13 ms |
| 100 KB | 2.88 ms | 2.85 ms | 38.94 ms | 2287.71 ms |
| 1 MB | 10.42 ms | 9.98 ms | 458.51 ms | 26372.61 ms |

Medians of five runs, two for RSA alone at 1 MB, on a laptop with an Intel Core i7-1260P. Source: [`results/benchmark.json`](results/benchmark.json), made by `scripts/benchmark.py`.

Hybrid includes signing and checking the signature, and RSA alone does not. RSA is still quicker at encrypting 1 KB. After that its time grows with the file, because every 318 bytes need an operation of their own, while hybrid needs a fixed number of RSA operations for a file of any size. The passphrase step is not included. It takes about one to two seconds, on purpose.

## Architecture

```mermaid
flowchart LR
    F["File"] --> A["Encrypt with a new AES key<br/>container.py"]
    A --> W["Wrap the AES key with RSA<br/>container.py"]
    W --> S["Sign everything<br/>container.py"]
    S --> V["vault/<br/>storage.py"]
    V --> C["Check signature and id<br/>container.py"]
    C --> D["Unwrap the key and decrypt<br/>container.py"]
    C -. "changed, swapped or forged" .-> R["Refused"]
    K["Key file and passphrase<br/>keys.py"] --> W
    K --> S
    K --> C
    classDef secret fill:#fde8c4,stroke:#c27c0e,color:#111
    classDef open fill:#dbeafe,stroke:#2563eb,color:#111
    class K secret
    class V open
```

> The yellow box stays with the user. The blue one is what an attacker is assumed to have.

Storing a 1 MB file goes like this. The app makes a 32-byte AES key that is used for this file only, and encrypts the content with it. RSA turns that key into 384 bytes that only the owner's private key can reverse. The signature adds another 384 bytes over all of it. The result is one file of 1,049,662 bytes in `vault/`, about 1 KB more than the original.

### Design decisions

| Decision | Why it fits here | What it costs |
|---|---|---|
| Sign every file | A tag shows that a file is intact, not who made it | Uploading needs the key file and passphrase too |
| Take the public signing key from the user's key file | One stored on the server could be replaced together with the files | Nobody else can check a file |
| Separate RSA keys for encrypting and signing | One key never does two jobs | A larger key file |
| scrypt for the passphrase, with 128 MB of memory per try | Guessing passphrases for a stolen key file gets expensive | A wait of one to two seconds each time |
| Keep uploads in memory | Werkzeug puts uploads over 500 KB into a temporary file, which would leave the unencrypted file on the disk | The limit of 50 MB |

The file format and the reasons in more detail are in [docs/architecture.md](docs/architecture.md).

## Tech stack

| Layer | Technology | Used for |
|---|---|---|
| Cryptography | cryptography 51.0.1 | AES-256-GCM, RSA-3072 with OAEP and PSS, SHA-256, scrypt |
| Web | Flask 3.1.3 | Pages, uploads, downloads |
| Interface | HTML, CSS and a small script | Works without the script too, and loads nothing from other sites |
| Checks | pytest 9.2.0, ruff 0.17.8 | Tests, linting and formatting |

## Quick start

You need Python 3.11 or later. It was run with 3.11.

1. Clone the repository.
   ```bash
   git clone https://github.com/Samruddhii03/Secure-File-Storage-Using-Hybrid-Cryptography.git
   cd Secure-File-Storage-Using-Hybrid-Cryptography
   ```
2. Create a virtual environment and install the dependencies.
   ```bash
   python -m venv .venv
   source .venv/bin/activate   # Windows: .venv\Scripts\activate
   pip install -r requirements.txt
   ```
3. Start the app, and open http://127.0.0.1:5000.
   ```bash
   python -m securestore.app
   ```

## Usage

1. **Create a key file** with a passphrase of at least 12 characters. It downloads as `my-key.sfskey`. Make a second copy.
2. **Store a file:** choose the file and your key file, and enter the passphrase.
3. **Open it** from the list, with the same key file.

Change a byte of a file in `vault/`, and try to open it again:

![A changed file is refused](docs/images/refused.png)

The two experiments write their results to `results/`:

```bash
python scripts/attack_test.py
python scripts/benchmark.py     # takes about a minute
```

## Project structure

```text
Secure-File-Storage-Using-Hybrid-Cryptography/
├── securestore/
│   ├── keys.py         # the key file: two RSA keys, locked with a passphrase
│   ├── container.py    # the stored form of a file: encrypt, sign, check, decrypt
│   ├── storage.py      # saves and lists stored files
│   ├── app.py          # the pages
│   ├── templates/
│   └── static/
├── scripts/            # the attacks and the benchmark
├── results/            # what they produced
├── tests/
└── docs/
```

## Development

| Task | Command |
|---|---|
| Install the tools | `pip install -r requirements-dev.txt` |
| Run the tests | `pytest` |
| Lint and format | `ruff check .` and `ruff format .` |

The 48 tests change every single byte of a small stored file, one at a time, cut it at every length, and go through the web app from a new key file to the downloaded file. The script in the browser has no automatic tests.

## Limitations

- **The server sees your key while it works.** Encryption happens in the app, so the key file, passphrase and file pass through its memory. A stolen storage folder is useless, but an attacker who controls the running app is not stopped.
- **Local use only.** There is no HTTPS, and it runs on Flask's development server. On a network, the passphrase would travel unprotected.
- **Names, sizes and dates are readable** in the storage folder.
- **Deleted files are not noticed.** Whoever can write to the folder can remove a file, and the list is simply shorter.
- **No accounts.** Everyone who can reach the app sees the list. They cannot open files without the key file.
- **No sharing, deleting or changing of keys yet.** The [roadmap](docs/roadmap.md) has the next steps.

## Documentation

| Document | Purpose |
|---|---|
| [docs/architecture.md](docs/architecture.md) | File formats, order of the checks, what happens on failure |
| [docs/roadmap.md](docs/roadmap.md) | What works now, and what comes next |

## Licence and credits

MIT, see [LICENSE](LICENSE). The algorithms come from the [cryptography](https://cryptography.io) library. None of them is implemented here.

Built by [Samruddhii03](https://github.com/Samruddhii03).
