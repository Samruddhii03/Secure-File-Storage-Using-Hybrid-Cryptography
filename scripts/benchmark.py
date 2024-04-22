"""Time hybrid encryption against RSA alone.

    python scripts/benchmark.py

"Hybrid" is what the app does, signature included. "RSA alone" cuts the file into pieces
of 318 bytes, the most that a 3072-bit key can take with OAEP and SHA-256, and does not sign.
Results go to results/benchmark.json. Takes about a minute.
"""

import json
import os
import platform
import statistics
import sys
import time
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from securestore.container import OAEP, seal, unseal  # noqa: E402
from securestore.keys import RSA_BITS, Identity, create_identity  # noqa: E402

SIZES = {"1 KB": 1024, "10 KB": 10 * 1024, "100 KB": 100 * 1024, "1 MB": 1024 * 1024}
RUNS = 5
SLOW_RUNS = 2  # RSA alone needs many seconds for 1 MB
BLOCK = RSA_BITS // 8
PIECE = BLOCK - 2 * 32 - 2
FILE_ID = "a" * 32


def rsa_encrypt(content: bytes, identity: Identity) -> bytes:
    public_key = identity.encryption.public_key()
    pieces = (content[i : i + PIECE] for i in range(0, len(content), PIECE))
    return b"".join(public_key.encrypt(piece, OAEP) for piece in pieces)


def rsa_decrypt(blob: bytes, identity: Identity) -> bytes:
    blocks = (blob[i : i + BLOCK] for i in range(0, len(blob), BLOCK))
    return b"".join(identity.encryption.decrypt(block, OAEP) for block in blocks)


def hybrid_encrypt(content: bytes, identity: Identity) -> bytes:
    return seal(content, "file.bin", FILE_ID, identity)


def hybrid_decrypt(blob: bytes, identity: Identity) -> bytes:
    return unseal(blob, FILE_ID, identity)[1]


METHODS = {
    "hybrid": (hybrid_encrypt, hybrid_decrypt),
    "RSA alone": (rsa_encrypt, rsa_decrypt),
}


def measure(encrypt, decrypt, content: bytes, identity: Identity, runs: int) -> dict:
    encrypt_ms, decrypt_ms = [], []
    for _ in range(runs):
        start = time.perf_counter()
        blob = encrypt(content, identity)
        middle = time.perf_counter()
        result = decrypt(blob, identity)
        end = time.perf_counter()
        if result != content:
            raise RuntimeError("the file did not come back identical")
        encrypt_ms.append((middle - start) * 1000)
        decrypt_ms.append((end - middle) * 1000)
    return {
        "runs": runs,
        "encrypt_ms": summary(encrypt_ms),
        "decrypt_ms": summary(decrypt_ms),
        "stored_bytes": len(blob),
    }


def summary(values: list[float]) -> dict[str, float]:
    return {
        "median": round(statistics.median(values), 2),
        "min": round(min(values), 2),
        "max": round(max(values), 2),
    }


def main() -> None:
    identity = create_identity()
    for encrypt, decrypt in METHODS.values():  # warm-up
        decrypt(encrypt(b"warm-up", identity), identity)
    rows = {}
    print(f"{'Size':8}{'Method':12}{'Encrypt ms':>12}{'Decrypt ms':>12}{'Stored':>12}")
    for size_name, size in SIZES.items():
        content = os.urandom(size)
        rows[size_name] = {}
        for name, (encrypt, decrypt) in METHODS.items():
            runs = SLOW_RUNS if (name, size_name) == ("RSA alone", "1 MB") else RUNS
            row = rows[size_name][name] = measure(encrypt, decrypt, content, identity, runs)
            print(
                f"{size_name:8}{name:12}{row['encrypt_ms']['median']:12.2f}"
                f"{row['decrypt_ms']['median']:12.2f}{row['stored_bytes']:12}"
            )
    report = {
        "machine": f"{platform.processor()}, {platform.system()}",
        "python": platform.python_version(),
        "cryptography": version("cryptography"),
        "sizes": rows,
    }
    path = ROOT / "results" / "benchmark.json"
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
