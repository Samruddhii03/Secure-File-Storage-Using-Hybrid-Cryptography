import os
from dataclasses import replace

import pytest

from securestore.container import SIGNATURE_LENGTH, ContainerError, seal, unseal

FILE_ID = "a" * 32
CONTENTS = {
    "text": "Grüße, नमस्ते\r\nline two\n".encode(),
    "every byte": bytes(range(256)) * 4,
    "empty": b"",
    "5 MB": os.urandom(5 * 1024 * 1024),
}


@pytest.mark.parametrize("content", CONTENTS.values(), ids=CONTENTS.keys())
def test_a_file_comes_back_identical(owner, content):
    blob = seal(content, "notes.bin", FILE_ID, owner)
    assert unseal(blob, FILE_ID, owner) == ("notes.bin", content)


def test_the_content_is_not_readable_in_the_stored_file(owner):
    assert b"salary: 90000" not in seal(b"salary: 90000", "a.txt", FILE_ID, owner)


def test_the_same_file_is_stored_differently_each_time(owner):
    content = b"same content" * 100
    first, second = (seal(content, "a.txt", FILE_ID, owner) for _ in range(2))
    encrypted = slice(-len(content) - SIGNATURE_LENGTH, -SIGNATURE_LENGTH)
    assert first[encrypted] != second[encrypted]


def test_another_key_cannot_open_a_file(owner, stranger):
    with pytest.raises(ContainerError):
        unseal(seal(b"private", "a.txt", FILE_ID, owner), FILE_ID, stranger)


def test_no_changed_byte_goes_unnoticed(owner):
    blob = seal(b"pay 100 to Asha", "a.txt", FILE_ID, owner)
    for position in range(len(blob)):
        changed = bytearray(blob)
        changed[position] ^= 1
        with pytest.raises(ContainerError):
            unseal(bytes(changed), FILE_ID, owner)


def test_no_shortened_file_is_opened(owner):
    blob = seal(b"pay 100 to Asha", "a.txt", FILE_ID, owner)
    for length in range(len(blob)):
        with pytest.raises(ContainerError):
            unseal(blob[:length], FILE_ID, owner)


def test_a_file_swapped_with_another_one_of_the_same_owner_is_refused(owner):
    other = seal(b"minutes", "minutes.txt", "b" * 32, owner)
    with pytest.raises(ContainerError):
        unseal(other, FILE_ID, owner)


def test_a_file_forged_with_the_owners_public_key_is_refused(owner, stranger):
    # The stranger knows the owner's public encryption key, but cannot sign as the owner.
    forger = replace(stranger, encryption=owner.encryption)
    forged = seal(b"pay 900 to Asha", "a.txt", FILE_ID, forger)
    with pytest.raises(ContainerError):
        unseal(forged, FILE_ID, owner)
