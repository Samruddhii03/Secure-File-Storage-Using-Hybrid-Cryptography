import json

import pytest

from securestore.keys import KeyFileError, load_key_file, save_key_file
from tests.conftest import PASSPHRASE


def test_the_right_passphrase_gives_the_same_keys_back(owner, key_file):
    loaded = load_key_file(key_file, PASSPHRASE)
    assert loaded.encryption.private_numbers() == owner.encryption.private_numbers()
    assert loaded.signing.private_numbers() == owner.signing.private_numbers()


def test_encryption_and_signing_use_different_keys(owner):
    assert owner.encryption.private_numbers() != owner.signing.private_numbers()


def test_a_wrong_passphrase_is_refused(key_file):
    with pytest.raises(KeyFileError, match="Wrong passphrase"):
        load_key_file(key_file, PASSPHRASE + "!")


def test_a_short_passphrase_is_refused_when_the_key_file_is_made(owner):
    with pytest.raises(KeyFileError, match="at least 12"):
        save_key_file(owner, "short")


def test_the_key_file_shows_no_private_key(key_file):
    assert set(json.loads(key_file)) == {"format", "salt", "nonce", "locked"}
    assert b"PRIVATE KEY" not in key_file


@pytest.mark.parametrize(
    "content",
    [b"", b"hello", b"[]", b"null", b"{}", b"\xff\xfe\x00", b'{"format": "something else"}'],
)
def test_other_files_are_not_accepted_as_key_files(content):
    with pytest.raises(KeyFileError, match="not a key file"):
        load_key_file(content, PASSPHRASE)
