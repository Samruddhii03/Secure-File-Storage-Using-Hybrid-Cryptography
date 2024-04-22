"""Attack stored files in seven ways, with more protection each time.

    python scripts/attack_test.py

The attacker can read and change the storage folder and knows the user's public key,
but has neither the key file nor the passphrase. Results go to results/attacks.json.
"""

import base64
import json
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from securestore import container  # noqa: E402
from securestore.keys import (  # noqa: E402
    Identity,
    KeyFileError,
    create_identity,
    load_key_file,
    save_key_file,
)

PASSPHRASE = "correct horse battery"  # noqa: S105, a made-up one for this script
SALARY = b"Salary for March: 50000 rupees"
MINUTES = b"Minutes of the meeting in March"


@dataclass
class Protection:
    name: str
    seal: Callable[[bytes, str, str, Identity], bytes]
    unseal: Callable[[bytes, str, Identity], tuple[str, bytes]]


def seal_without_tag(content: bytes, name: str, file_id: str, identity: Identity) -> bytes:
    """AES in counter mode and RSA, with nothing that notices a change."""
    file_key, nonce = os.urandom(32), os.urandom(16)
    fields = {
        "id": file_id,
        "name": name,
        "wrapped_key": base64.b64encode(
            identity.encryption.public_key().encrypt(file_key, container.OAEP)
        ).decode(),
        "nonce": base64.b64encode(nonce).decode(),
    }
    header = json.dumps(fields).encode()
    encryptor = Cipher(algorithms.AES(file_key), modes.CTR(nonce)).encryptor()
    return container.MAGIC + len(header).to_bytes(4, "big") + header + encryptor.update(content)


def unseal_without_tag(blob: bytes, file_id: str, identity: Identity) -> tuple[str, bytes]:
    header, start = container.split_header(blob)
    try:
        file_key = identity.encryption.decrypt(
            base64.b64decode(header["wrapped_key"]), container.OAEP
        )
    except ValueError as error:
        raise container.REFUSED from error
    nonce = base64.b64decode(header["nonce"])
    decryptor = Cipher(algorithms.AES(file_key), modes.CTR(nonce)).decryptor()
    return header["name"], decryptor.update(blob[len(start) :])


PROTECTIONS = [
    Protection("encryption only", seal_without_tag, unseal_without_tag),
    Protection(
        "with GCM tag",
        lambda *parts: container.seal(*parts)[: -container.SIGNATURE_LENGTH],
        lambda blob, file_id, identity: container.decrypt(blob, identity),
    ),
    Protection("with GCM and signature", container.seal, container.unseal),
]


def attack(protection: Protection, owner: Identity, attacker: Identity) -> dict[str, str]:
    salary_id, minutes_id = "a" * 32, "b" * 32
    salary = protection.seal(SALARY, "salary.txt", salary_id, owner)
    minutes = protection.seal(MINUTES, "minutes.txt", minutes_id, owner)
    if protection.unseal(salary, salary_id, owner) != ("salary.txt", SALARY):
        raise RuntimeError(f"{protection.name}: the untouched file does not open")

    first_content_byte = len(container.split_header(salary)[1])
    changed = bytearray(salary)
    changed[first_content_byte + SALARY.index(b"5")] ^= ord("5") ^ ord("9")
    forged = protection.seal(
        b"Salary for March: 10 rupees", "salary.txt", salary_id, forger(owner, attacker)
    )
    stored_files = {
        "change one byte of the content": (bytes(changed), owner),
        "change the name of the file": (salary.replace(b"salary.txt", b"budget.txt"), owner),
        "cut off the end": (salary[:-7], owner),
        "swap two of the user's files": (minutes, owner),
        "replace the file with a forged one": (forged, owner),
        "open it with another key": (salary, attacker),
    }
    results = {}
    for name, (blob, identity) in stored_files.items():
        try:
            shown_name, content = protection.unseal(blob, salary_id, identity)
            results[name] = f"opened: {shown_name}, {content.decode(errors='replace')!r}"
        except container.ContainerError:
            results[name] = "refused"
    results["open the key file with a wrong passphrase"] = try_wrong_passphrase(owner)
    return results


def forger(owner: Identity, attacker: Identity) -> Identity:
    """The owner's encryption key, of which seal uses only the public half, and no way to
    sign as the owner."""
    return Identity(encryption=owner.encryption, signing=attacker.signing)


def try_wrong_passphrase(owner: Identity) -> str:
    try:
        load_key_file(save_key_file(owner, PASSPHRASE), PASSPHRASE.upper())
        return "opened"
    except KeyFileError:
        return "refused"


def main() -> None:
    owner, attacker = create_identity(), create_identity()
    results = {p.name: attack(p, owner, attacker) for p in PROTECTIONS}
    names = list(results)
    print(f"{'Attack':44}" + "".join(f"{name:20}" for name in names))
    for attack_name in results[names[0]]:
        outcomes = (results[name][attack_name].split(":")[0] for name in names)
        print(f"{attack_name:44}" + "".join(f"{outcome:20}" for outcome in outcomes))
    path = ROOT / "results" / "attacks.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"\nWhat the user would have seen is in {path.relative_to(ROOT).as_posix()}")


if __name__ == "__main__":
    main()
