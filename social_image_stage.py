"""Private bounded staging ledger for single-image publication.

The gateway must derive owner from its trusted local context; callers must never provide an arbitrary path. Sealed
bytes remain immutable, but sealing is not an approval or a publication.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import hmac
import os
from pathlib import Path
import sqlite3
import time

from social_image import MAX_BYTES, inspect_png
from social_publication import HEX32, HEX64, _check, _integer, _secure_directory, _secure_file

MAX_CHUNK = 64 * 1024
MAX_RECORDS = 8
MAX_HISTORY = 10000
MAX_RESERVED = 20 * 1024 * 1024
STAGE_TTL = 3600


class ImageStage:
    def __init__(self, directory: Path, clock=lambda: int(time.time())):
        directory = Path(directory).absolute()
        _secure_directory(directory)
        path = directory / "image-staging.sqlite3"
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        _secure_file(path)
        for suffix in ("-journal", "-wal", "-shm"):
            sidecar = Path(str(path) + suffix)
            if os.path.lexists(sidecar):
                _secure_file(sidecar)
        self.db = sqlite3.connect(path, isolation_level=None, timeout=5)
        self.db.row_factory = sqlite3.Row
        self.clock = clock
        try:
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA secure_delete=ON")
            with self._tx():
                version = self.db.execute("PRAGMA user_version").fetchone()[0]
                if version == 0:
                    self.db.execute("""CREATE TABLE stages(
                        id TEXT PRIMARY KEY, owner TEXT NOT NULL, sha TEXT NOT NULL,
                        size INTEGER NOT NULL, created INTEGER NOT NULL,
                        payload BLOB NOT NULL, sealed INTEGER NOT NULL DEFAULT 0,
                        discarded INTEGER NOT NULL DEFAULT 0,
                        CHECK (length(payload) <= size), CHECK(sealed IN (0,1)),
                        CHECK(discarded IN (0,1)), CHECK(NOT (sealed AND discarded)))""")
                    self.db.execute("PRAGMA user_version=1")
                elif version != 1:
                    raise RuntimeError("unsupported image staging schema")
        except BaseException:
            self.db.close()
            raise

    @contextmanager
    def _tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.rollback()
            raise
        else:
            self.db.commit()

    def close(self):
        self.db.close()

    def _row(self, owner, upload_id):
        _check(owner, HEX64, "owner")
        _check(upload_id, HEX32, "upload id")
        row = self.db.execute("SELECT * FROM stages WHERE id=? AND owner=?", (upload_id, owner)).fetchone()
        if row is None:
            raise LookupError("image unavailable")
        return row

    def _active(self, row):
        # Sealed images remain available until explicit private integration
        # adopts them under a separately reviewed retention policy.
        if row["discarded"]:
            raise ValueError("image stage discarded")
        if not row["sealed"] and not row["created"] <= self.clock() < row["created"] + STAGE_TTL:
            raise ValueError("image stage expired")

    def _view(self, row):
        return {"id": row["id"], "size": row["size"], "sha256": row["sha"],
                "received": len(row["payload"]), "sealed": bool(row["sealed"]),
                "expires_at": None if row["sealed"] else row["created"] + STAGE_TTL}

    def begin(self, owner, upload_id, size, sha256):
        _check(owner, HEX64, "owner")
        _check(upload_id, HEX32, "upload id")
        _check(sha256, HEX64, "image digest")
        _integer(size, "image size", 45, MAX_BYTES)
        with self._tx():
            existing = self.db.execute("SELECT * FROM stages WHERE id=?", (upload_id,)).fetchone()
            if existing is not None:
                if (existing["owner"], existing["size"], existing["sha"]) != (owner, size, sha256):
                    raise ValueError("image upload id unavailable")
                self._active(existing)
                return self._view(existing)
            if self.db.execute("SELECT COUNT(*) FROM stages").fetchone()[0] >= MAX_HISTORY:
                raise ValueError("image staging history full")
            count, reserved = self.db.execute("SELECT COUNT(*),COALESCE(SUM(size),0) FROM stages WHERE discarded=0").fetchone()
            if count >= MAX_RECORDS or reserved + size > MAX_RESERVED:
                raise ValueError("image staging quota exceeded")
            self.db.execute("INSERT INTO stages(id,owner,sha,size,created,payload) VALUES(?,?,?,?,?,?)",
                            (upload_id, owner, sha256, size, self.clock(), b""))
            return self._view(self._row(owner, upload_id))

    def append(self, owner, upload_id, offset, part):
        _integer(offset, "chunk offset", 0, MAX_BYTES)
        if type(part) is not bytes or not 1 <= len(part) <= MAX_CHUNK:
            raise ValueError("invalid image chunk")
        with self._tx():
            row = self._row(owner, upload_id)
            self._active(row)
            blob = row["payload"]
            end = offset + len(part)
            if end <= len(blob):
                if not hmac.compare_digest(blob[offset:end], part):
                    raise ValueError("different repeated chunk")
                return self._view(row)
            if row["sealed"] or offset != len(blob) or end > row["size"]:
                raise ValueError("invalid image chunk range")
            self.db.execute("UPDATE stages SET payload=? WHERE id=?", (blob + part, upload_id))
            return self._view(self._row(owner, upload_id))

    def seal(self, owner, upload_id):
        with self._tx():
            row = self._row(owner, upload_id)
            self._active(row)
            if len(row["payload"]) != row["size"] or not hmac.compare_digest(hashlib.sha256(row["payload"]).hexdigest(), row["sha"]):
                raise ValueError("incomplete or different image")
            manifest = inspect_png(row["payload"])
            self.db.execute("UPDATE stages SET sealed=1 WHERE id=?", (upload_id,))
            return self._view(self._row(owner, upload_id)) | {"width": manifest.width, "height": manifest.height, "mime": manifest.mime}

    def status(self, owner, upload_id):
        row = self._row(owner, upload_id)
        self._active(row)
        return self._view(row)

    def sealed_bytes(self, owner, upload_id):
        """Private integration only. Not a data-returning gateway operation."""
        row = self._row(owner, upload_id)
        if not row["sealed"]:
            raise ValueError("image not sealed")
        manifest = inspect_png(row["payload"])
        if manifest.size != row["size"] or not hmac.compare_digest(manifest.sha256, row["sha"]):
            raise ValueError("sealed image differs from manifest")
        return manifest, row["payload"]

    def adopt(self, owner, upload_id, sha256):
        """Private only: clear duplicate staging bytes after exact immutable
        publication ledger commit. Never exposed as an independent operation.
        Tombstones bind the ID and digest for retries; the queue owns the bytes.
        """
        _check(sha256, HEX64, "image digest")
        with self._tx():
            row = self._row(owner, upload_id)
            if row['sha'] != sha256:
                raise ValueError('image stage differs')
            if row['discarded']:
                return
            if not row['sealed']:
                raise ValueError('image stage not sealed')
            self.db.execute("UPDATE stages SET sealed=0,discarded=1,payload=? WHERE id=?", (b"", upload_id))

    def abort(self, owner, upload_id):
        """Only unsealed staging data may be removed; not a publication cancel."""
        with self._tx():
            row = self._row(owner, upload_id)
            if row["sealed"]:
                raise ValueError("sealed image cannot be aborted")
            self.db.execute("UPDATE stages SET discarded=1,payload=? WHERE id=?", (b"", upload_id))

    def collect_expired(self):
        """Private maintenance only. Never remove a sealed attachment here."""
        with self._tx():
            return self.db.execute("UPDATE stages SET discarded=1,payload=? WHERE sealed=0 AND discarded=0 AND created<=?",
                                   (b"", self.clock() - STAGE_TTL)).rowcount
