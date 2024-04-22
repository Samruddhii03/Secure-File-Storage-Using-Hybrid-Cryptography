"""The web app: create a key file, store files, open them again."""

import io
from pathlib import Path

from flask import Flask, Request, Response, abort, redirect, render_template, request, url_for
from flask import send_file as send

from securestore.container import ContainerError, seal, unseal
from securestore.keys import (
    MIN_PASSPHRASE,
    Identity,
    KeyFileError,
    create_identity,
    load_key_file,
    save_key_file,
)
from securestore.storage import Storage

MAX_FILE_MB = 50
MAX_KEY_FILE = 64 * 1024
MAX_NAME = 200


class InputError(Exception):
    """Something is missing in the form. The message can be shown to the user."""


class InMemoryRequest(Request):
    """Werkzeug writes larger uploads to a temporary file. That would leave the
    unencrypted file on the disk of the server, so uploads stay in memory."""

    def _get_file_stream(self, *args, **kwargs) -> io.BytesIO:
        return io.BytesIO()


def create_app(vault: Path) -> Flask:
    app = Flask(__name__)
    app.request_class = InMemoryRequest
    app.config["MAX_CONTENT_LENGTH"] = (MAX_FILE_MB + 1) * 1024 * 1024
    app.jinja_env.filters["filesize"] = format_size
    storage = Storage(vault)

    @app.get("/")
    def home():
        new = request.args.get("stored", "")
        return home_page(new=new)

    def home_page(error: str = "", new: str = "", status: int = 200):
        files = storage.list_files()
        added = next((file for file in files if file.id == new), None)
        page = render_template(
            "home.html", files=files, added=added, error=error, max_mb=MAX_FILE_MB
        )
        return page, status

    @app.post("/files")
    def store():
        try:
            upload = request.files.get("file")
            if not upload or not upload.filename:
                raise InputError("Choose a file to store.")
            content = upload.read()
            if len(content) > MAX_FILE_MB * 1024 * 1024:
                abort(413)
            identity = identity_from_form()
        except (InputError, KeyFileError) as error:
            return home_page(error=str(error), status=400)
        file_id = storage.new_id()
        storage.save(file_id, seal(content, clean_name(upload.filename), file_id, identity))
        return redirect(url_for("home", stored=file_id), code=303)

    @app.route("/files/<file_id>", methods=["GET", "POST"])
    def open_file(file_id: str):
        try:
            file = storage.describe(file_id)
            if request.method == "GET":
                return render_template("open.html", file=file)
            name, content = unseal(storage.load(file_id), file_id, identity_from_form())
        except FileNotFoundError:
            abort(404)
        except (InputError, KeyFileError) as error:
            return render_template("open.html", file=file, error=str(error)), 400
        except ContainerError as error:
            return render_template("open.html", file=file, error=str(error), refused=True), 409
        return download(content, name)

    @app.route("/key", methods=["GET", "POST"])
    def key():
        if request.method == "GET":
            return render_template("key.html", min_length=MIN_PASSPHRASE)
        passphrase = request.form.get("passphrase", "")
        try:
            if passphrase != request.form.get("repeat", ""):
                raise InputError("The two passphrases are different.")
            if len(passphrase) < MIN_PASSPHRASE:
                raise InputError(f"The passphrase needs at least {MIN_PASSPHRASE} characters.")
            content = save_key_file(create_identity(), passphrase)
        except (InputError, KeyFileError) as error:
            page = render_template("key.html", min_length=MIN_PASSPHRASE, error=str(error))
            return page, 400
        return download(content, "my-key.sfskey")

    @app.errorhandler(404)
    def not_found(_error):
        return message_page("Nothing here", "This page or stored file does not exist."), 404

    @app.errorhandler(413)
    def too_large(_error):
        text = f"Files can have up to {MAX_FILE_MB} MB. Nothing was stored."
        return message_page("File too large", text), 413

    @app.after_request
    def add_headers(response: Response) -> Response:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    return app


def identity_from_form() -> Identity:
    key_file = request.files.get("key_file")
    if not key_file or not key_file.filename:
        raise InputError("Choose your key file.")
    passphrase = request.form.get("passphrase", "")
    if not passphrase:
        raise InputError("Enter the passphrase of your key file.")
    return load_key_file(key_file.read(MAX_KEY_FILE), passphrase)


def clean_name(filename: str) -> str:
    """Keep the last part of a path, without control characters."""
    name = filename.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(char for char in name if char.isprintable()).strip()
    return name[-MAX_NAME:] or "unnamed"


def format_size(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / 1024 / 1024:.1f} MB"


def download(content: bytes, name: str) -> Response:
    return send(
        io.BytesIO(content),
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=name,
    )


def message_page(title: str, text: str) -> str:
    return render_template("message.html", title=title, text=text)


if __name__ == "__main__":
    create_app(Path(__file__).resolve().parent.parent / "vault").run(host="127.0.0.1", port=5000)
