import io
import tempfile

import pytest

from securestore.app import MAX_FILE_MB, clean_name, create_app
from securestore.keys import save_key_file
from securestore.storage import Storage
from tests.conftest import PASSPHRASE

SECRET = b"the plan for March\x00\xff"


@pytest.fixture
def vault(tmp_path):
    return tmp_path / "vault"


@pytest.fixture
def client(vault):
    return create_app(vault).test_client()


def form(key_file, passphrase=PASSPHRASE, **files):
    data = {"key_file": (io.BytesIO(key_file), "my-key.sfskey"), "passphrase": passphrase}
    data.update({name: (io.BytesIO(content), title) for name, (content, title) in files.items()})
    return data


def store(client, key_file, content=SECRET, name="plan.txt"):
    response = client.post("/files", data=form(key_file, file=(content, name)))
    assert response.status_code == 303
    return response.location.rsplit("=", 1)[1]


def test_from_a_new_key_file_to_the_downloaded_file(client, vault):
    key = client.post("/key", data={"passphrase": PASSPHRASE, "repeat": PASSPHRASE})
    assert "filename=my-key.sfskey" in key.headers["Content-Disposition"]

    file_id = store(client, key.data, name="Pläne मार्च.txt")
    assert "Pläne मार्च.txt" in client.get("/").text

    opened = client.post(f"/files/{file_id}", data=form(key.data))
    assert opened.data == SECRET
    assert opened.headers["Cache-Control"] == "no-store"
    assert "filename*=UTF-8''Pl%C3%A4ne" in opened.headers["Content-Disposition"]


def test_only_encrypted_data_is_written_to_the_vault(client, vault, key_file):
    file_id = store(client, key_file)
    assert [path.name for path in vault.iterdir()] == [f"{file_id}.sfs"]
    stored = (vault / f"{file_id}.sfs").read_bytes()
    assert SECRET not in stored
    assert PASSPHRASE.encode() not in stored


def test_a_large_upload_is_never_written_to_a_temporary_file(client, key_file, monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the unencrypted upload went to a temporary file")

    monkeypatch.setattr("werkzeug.formparser.SpooledTemporaryFile", refuse, raising=False)
    monkeypatch.setattr("werkzeug.formparser.TemporaryFile", refuse, raising=False)
    monkeypatch.setattr(tempfile, "TemporaryFile", refuse)
    store(client, key_file, content=b"x" * 2_000_000)


def test_a_changed_file_is_refused_and_nothing_of_it_is_sent(client, vault, key_file):
    file_id = store(client, key_file)
    path = vault / f"{file_id}.sfs"
    blob = bytearray(path.read_bytes())
    blob[-400] ^= 1
    path.write_bytes(blob)
    response = client.post(f"/files/{file_id}", data=form(key_file))
    assert response.status_code == 409
    assert "was changed after it was stored" in response.text
    assert "the plan" not in response.text


def test_the_wrong_passphrase_or_key_file_opens_nothing(client, key_file, stranger):
    file_id = store(client, key_file)
    wrong = client.post(f"/files/{file_id}", data=form(key_file, "not the passphrase"))
    assert (wrong.status_code, "Wrong passphrase" in wrong.text) == (400, True)
    other = client.post(f"/files/{file_id}", data=form(save_key_file(stranger, PASSPHRASE)))
    assert other.status_code == 409


@pytest.mark.parametrize("file_id", ["f" * 32, "../app.py", "..%2F..%2FREADME", "A" * 32, "x"])
def test_unknown_ids_and_paths_are_not_found(client, file_id):
    assert client.get(f"/files/{file_id}").status_code == 404


@pytest.mark.parametrize("file_id", ["../outside", "..\\outside"])
def test_a_path_cannot_reach_a_file_outside_the_vault(vault, file_id):
    storage = Storage(vault)
    (vault.parent / "outside.sfs").write_bytes(b"not yours")
    for read in (storage.load, storage.describe):
        with pytest.raises(FileNotFoundError):
            read(file_id)


def test_a_file_over_the_limit_is_not_stored(client, vault, key_file):
    too_large = bytes(MAX_FILE_MB * 1024 * 1024 + 1)
    response = client.post("/files", data=form(key_file, file=(too_large, "big.bin")))
    assert response.status_code == 413
    assert "up to 50 MB" in response.text
    assert not list(vault.iterdir())


def test_missing_input_is_named(client, key_file):
    assert "Choose a file" in client.post("/files", data={}).text
    data = {"file": (io.BytesIO(b"x"), "a.txt")}
    assert "Choose your key file" in client.post("/files", data=data).text
    data = form(key_file, passphrase="", file=(b"x", "a.txt"))
    assert "Enter the passphrase" in client.post("/files", data=data).text
    different = client.post("/key", data={"passphrase": PASSPHRASE, "repeat": "other"})
    assert "are different" in different.text


@pytest.mark.parametrize(
    "header",
    [
        b"{}",
        b"[1]",
        b"nonsense",
        b'{"name": 1, "size": "x", "stored": 2}',
        b'{"name": "a", "size": 1, "stored": "2026-01-01"}',
    ],
)
def test_a_damaged_file_does_not_break_the_list(client, vault, key_file, header):
    store(client, key_file)
    blob = b"SFS1" + len(header).to_bytes(4, "big") + header
    (vault / ("c" * 32 + ".sfs")).write_bytes(blob)
    page = client.get("/")
    assert page.status_code == 200
    assert "Damaged file" in page.text
    assert "plan.txt" in page.text


def test_a_file_name_cannot_put_html_into_the_page(client, key_file):
    store(client, key_file, name="<img src=x onerror=alert(1)>.txt")
    assert "<img src=x" not in client.get("/").text


@pytest.mark.parametrize(
    ("given", "kept"),
    [
        ("C:\\Users\\me\\a.txt", "a.txt"),
        ("../../etc/passwd", "passwd"),
        ("a\r\nb.txt", "ab.txt"),
        ("/", "unnamed"),
        ("x" * 300 + ".pdf", "x" * 196 + ".pdf"),
    ],
)
def test_file_names_are_reduced_to_a_plain_name(given, kept):
    assert clean_name(given) == kept
