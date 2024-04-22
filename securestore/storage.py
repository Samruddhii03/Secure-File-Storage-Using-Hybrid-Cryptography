"""Stored files on disk, one container per file, named by a random id."""

import os
import re
import secrets
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from securestore.container import ContainerError, read_header

FILE_ID = re.compile(r"[0-9a-f]{32}")


@dataclass(frozen=True)
class StoredFile:
    """What the list shows. Name, size and date are unchecked until the file is opened."""

    id: str
    name: str
    size: int
    stored: datetime | None
    damaged: bool = False


class Storage:
    def __init__(self, folder: Path):
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def new_id() -> str:
        return secrets.token_hex(16)

    def save(self, file_id: str, blob: bytes) -> None:
        """Write under a temporary name first, so that a crash leaves no half file."""
        path = self._path(file_id)
        part = path.with_suffix(".part")
        try:
            with open(part, "xb") as file:
                file.write(blob)
                file.flush()
                os.fsync(file.fileno())
            os.replace(part, path)
        finally:
            part.unlink(missing_ok=True)

    def load(self, file_id: str) -> bytes:
        """Raises FileNotFoundError for an unknown id, and for anything that is not an id."""
        return self._path(file_id).read_bytes()

    def describe(self, file_id: str) -> StoredFile:
        try:
            with open(self._path(file_id), "rb") as file:
                header = read_header(file)
            name, size = header["name"], header["size"]
            stored = datetime.fromisoformat(header["stored"])
            if type(name) is not str or type(size) is not int or stored.tzinfo is None:
                raise ValueError("unexpected value in the header")
        except (ContainerError, KeyError, TypeError, ValueError):
            return StoredFile(file_id, "Damaged file", 0, None, damaged=True)
        return StoredFile(file_id, name, size, stored)

    def list_files(self) -> list[StoredFile]:
        """Newest first, damaged ones last."""
        ids = [path.stem for path in self.folder.glob("*.sfs") if FILE_ID.fullmatch(path.stem)]
        files = [self.describe(file_id) for file_id in ids]
        return sorted(files, key=lambda f: f.stored.timestamp() if f.stored else 0, reverse=True)

    def _path(self, file_id: str) -> Path:
        if not FILE_ID.fullmatch(file_id):
            raise FileNotFoundError(file_id)
        return self.folder / f"{file_id}.sfs"
