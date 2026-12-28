import pytest

from securestore.keys import create_identity, save_key_file

PASSPHRASE = "correct horse battery"


@pytest.fixture(scope="session")
def owner():
    return create_identity()


@pytest.fixture(scope="session")
def stranger():
    return create_identity()


@pytest.fixture(scope="session")
def key_file(owner):
    return save_key_file(owner, PASSPHRASE)
