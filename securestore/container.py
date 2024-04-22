"""The stored form of a file.

    "SFS1" | header length, 4 bytes | header, JSON | encrypted content | signature

The header holds the id, name, size, date, wrapped AES key and nonce. It is readable
without a key. The signature covers everything before it.
"""

import base64
import json
import os
import struct
from datetime import UTC, datetime
from typing import BinaryIO

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from securestore.keys import RSA_BITS, Identity

MAGIC = b"SFS1"
MAX_HEADER = 16 * 1024
SIGNATURE_LENGTH = RSA_BITS // 8
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


class ContainerError(Exception):
    """The stored file cannot be opened. The message can be shown to the user."""


REFUSED = ContainerError(
    "This file was changed after it was stored, or it was stored with a different key file. "
    "It was not opened."
)


def seal(content: bytes, name: str, file_id: str, identity: Identity) -> bytes:
    """Encrypt a file with a new AES key, wrap that key with RSA, and sign the result."""
    file_key, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
    header = json.dumps(
        {
            "id": file_id,
            "name": name,
            "size": len(content),
            "stored": datetime.now(UTC).isoformat(timespec="seconds"),
            "wrapped_key": _b64(identity.encryption.public_key().encrypt(file_key, OAEP)),
            "nonce": _b64(nonce),
        }
    ).encode()
    start = MAGIC + struct.pack(">I", len(header)) + header
    signed_part = start + AESGCM(file_key).encrypt(nonce, content, start)
    return signed_part + identity.signing.sign(signed_part, PSS, hashes.SHA256())


def unseal(blob: bytes, file_id: str, identity: Identity) -> tuple[str, bytes]:
    """Return name and content, or raise ContainerError without returning any of it.

    The public key for the signature comes from the user's own key file. One stored next
    to the files could be replaced together with them.
    """
    signed_part, signature = blob[:-SIGNATURE_LENGTH], blob[-SIGNATURE_LENGTH:]
    try:
        identity.signing.public_key().verify(signature, signed_part, PSS, hashes.SHA256())
    except InvalidSignature as error:
        raise REFUSED from error
    # Another file of the same owner also has a valid signature, so the id has to match.
    if split_header(signed_part)[0].get("id") != file_id:
        raise REFUSED
    return decrypt(signed_part, identity)


def decrypt(signed_part: bytes, identity: Identity) -> tuple[str, bytes]:
    """The step after the signature check. On its own it accepts forged files."""
    header, start = split_header(signed_part)
    try:
        file_key = identity.encryption.decrypt(base64.b64decode(header["wrapped_key"]), OAEP)
        content = AESGCM(file_key).decrypt(
            base64.b64decode(header["nonce"]), signed_part[len(start) :], start
        )
    except (InvalidTag, ValueError, KeyError, TypeError) as error:
        raise REFUSED from error
    return header["name"], content


def split_header(blob: bytes) -> tuple[dict, bytes]:
    """Return the header, and the raw bytes from the start of the file to its end."""
    fixed = len(MAGIC) + 4
    length = _header_length(blob[:fixed])
    start = blob[: fixed + length]
    return _parse_header(start[fixed:], length), start


def read_header(file: BinaryIO) -> dict:
    """Read only the header, for the file list. Nothing in it has been checked yet."""
    length = _header_length(file.read(len(MAGIC) + 4))
    return _parse_header(file.read(length), length)


def _header_length(fixed: bytes) -> int:
    if len(fixed) != len(MAGIC) + 4 or not fixed.startswith(MAGIC):
        raise ContainerError("This is not a stored file, or its beginning is damaged.")
    length = struct.unpack(">I", fixed[len(MAGIC) :])[0]
    if length > MAX_HEADER:
        raise ContainerError("The header of this stored file is damaged.")
    return length


def _parse_header(raw: bytes, length: int) -> dict:
    try:
        header = json.loads(raw)
    except ValueError as error:
        raise ContainerError("The header of this stored file is damaged.") from error
    if len(raw) != length or not isinstance(header, dict):
        raise ContainerError("The header of this stored file is damaged.")
    return header


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()
