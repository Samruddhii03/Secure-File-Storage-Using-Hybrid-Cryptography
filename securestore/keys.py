"""The user's key file: two RSA private keys, locked with a passphrase.

One key unwraps file keys, the other signs. Neither is ever used for both.
"""

import base64
import json
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

RSA_BITS = 3072
MIN_PASSPHRASE = 12
FORMAT = "secure-file-storage key, version 1"

# These belong to version 1 of the format. They are not read from the key file,
# because an uploaded file could otherwise ask for any amount of memory.
SCRYPT_COST = {"n": 2**17, "r": 8, "p": 1}


class KeyFileError(Exception):
    """The key file cannot be used. The message can be shown to the user."""


@dataclass(frozen=True)
class Identity:
    encryption: rsa.RSAPrivateKey
    signing: rsa.RSAPrivateKey


def create_identity() -> Identity:
    return Identity(encryption=_new_rsa_key(), signing=_new_rsa_key())


def save_key_file(identity: Identity, passphrase: str) -> bytes:
    """Return the content of a key file. Raises KeyFileError for a short passphrase."""
    if len(passphrase) < MIN_PASSPHRASE:
        raise KeyFileError(f"The passphrase needs at least {MIN_PASSPHRASE} characters.")
    keys = {"encryption": _to_text(identity.encryption), "signing": _to_text(identity.signing)}
    secret = json.dumps(keys).encode()
    salt, nonce = os.urandom(16), os.urandom(12)
    locked = AESGCM(_derive(passphrase, salt)).encrypt(nonce, secret, FORMAT.encode())
    return json.dumps(
        {"format": FORMAT, "salt": _b64(salt), "nonce": _b64(nonce), "locked": _b64(locked)},
        indent=2,
    ).encode()


def load_key_file(content: bytes, passphrase: str) -> Identity:
    """Unlock a key file. Raises KeyFileError if it is damaged or the passphrase is wrong."""
    try:
        fields = json.loads(content)
        if fields["format"] != FORMAT:
            raise ValueError("unknown format")
        salt, nonce, locked = (
            base64.b64decode(fields[name], validate=True) for name in ("salt", "nonce", "locked")
        )
        if len(salt) != 16 or len(nonce) != 12:
            raise ValueError("unexpected length")
    except (ValueError, KeyError, TypeError) as error:
        raise KeyFileError("This is not a key file from this app.") from error
    try:
        secret = AESGCM(_derive(passphrase, salt)).decrypt(nonce, locked, FORMAT.encode())
    except InvalidTag as error:
        raise KeyFileError("Wrong passphrase, or the key file is damaged.") from error
    keys = json.loads(secret)
    return Identity(encryption=_from_text(keys["encryption"]), signing=_from_text(keys["signing"]))


def _derive(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, **SCRYPT_COST).derive(passphrase.encode())


def _new_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)


def _to_text(key: rsa.RSAPrivateKey) -> str:
    return _b64(
        key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def _from_text(text: str) -> rsa.RSAPrivateKey:
    return serialization.load_der_private_key(base64.b64decode(text), password=None)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()
