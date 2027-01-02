"""Portable, private social-publication queue. No network calls at import time.

This module is a worker-side component, not an MCP authorization boundary.
The gateway must supply an independently authorized owner and account alias.
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict
import json
import os
import re
import sqlite3
import stat
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

MAX_FUTURE = 90 * 86400
MAX_LATE = 3600
MAX_RECORDS = 10000
MAX_BATCH = 50
MAX_REVIEWS = 10000
MAX_IMAGE_BYTES_RETAINED = 100_000_000
REVIEW_TTL = 1800
HEX32 = re.compile(r"[0-9a-f]{32}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
SLUG = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
REMOTE_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")


class Rejected(Exception):
    """Fixed reason: no publication was attempted or provider rejected it."""


class Uncertain(Exception):
    """An external publication may have happened. Never retry automatically."""


class Adapter(Protocol):
    platform: str
    account: str
    identity: str

    def validate(self, text: str) -> None: ...
    def publish(self, text: str) -> str: ...


def _check(value, pattern, label):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f"invalid {label}")


def _integer(value, label, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"invalid {label}")


def _digest(payload):
    return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def _now():
    return int(time.time())


def _month(now):
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m")


def _secure_directory(path: Path):
    # The directory must be preprovisioned by the operator. Never follow symlinks.
    s = path.lstat()
    if (path.resolve() != path or s.st_uid != os.getuid()
            or not stat.S_ISDIR(s.st_mode) or stat.S_IMODE(s.st_mode) != 0o700):
        raise PermissionError("unsafe publication directory")


def _secure_file(path: Path):
    s = path.lstat()
    if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid()
            or stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1):
        raise PermissionError("unsafe publication file")


class Queue:
    """SQLite ledger. One immutable request ID per intended publication."""

    def __init__(self, directory: Path, clock=_now):
        directory = Path(directory).absolute()
        _secure_directory(directory)
        path = directory / "publications.sqlite3"
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        _secure_file(path)
        # Rollback journal files remain in the owner-only directory.
        for suffix in ("-journal", "-wal", "-shm"):
            sidecar = Path(str(path) + suffix)
            if os.path.lexists(sidecar):
                _secure_file(sidecar)
        self.db = sqlite3.connect(path, isolation_level=None, timeout=5)
        self.db.row_factory = sqlite3.Row
        self.clock = clock
        try:
            self.db.execute("PRAGMA synchronous=FULL")
            with self._tx():
                version = self.db.execute("PRAGMA user_version").fetchone()[0]
                if version == 0:
                    self.db.execute("""CREATE TABLE publications(
                        id TEXT PRIMARY KEY, owner TEXT NOT NULL, platform TEXT NOT NULL,
                        account TEXT NOT NULL, identity TEXT NOT NULL, body TEXT NOT NULL, due_at INTEGER NOT NULL,
                        digest TEXT NOT NULL, created_at INTEGER NOT NULL,
                        state TEXT NOT NULL CHECK(state IN ('draft','approved','sending',
                            'published','failed','uncertain','cancelled','expired')),
                        approved_at INTEGER, attempt_at INTEGER, attempt_month TEXT,
                        reserved_microusd INTEGER, remote_id TEXT, reason TEXT
                    )""")
                    self.db.execute("CREATE INDEX publication_due ON publications(state, due_at)")
                    self.db.execute("PRAGMA user_version=1")
                elif version not in (1, 2, 3):
                    raise RuntimeError("unsupported publication schema")
                if version < 2:
                    self.db.execute("""CREATE TABLE campaign_reviews(
                        id TEXT PRIMARY KEY, owner TEXT NOT NULL, ids TEXT NOT NULL,
                        digest TEXT NOT NULL, profile_digest TEXT NOT NULL,
                        created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
                        approved_at INTEGER
                    )""")
                    self.db.execute("PRAGMA user_version=2")
                if version < 3:
                    self.db.execute("""CREATE TABLE publication_images(
                        id TEXT PRIMARY KEY, upload_id TEXT NOT NULL UNIQUE,
                        sha256 TEXT NOT NULL, size INTEGER NOT NULL, width INTEGER NOT NULL, height INTEGER NOT NULL,
                        mime TEXT NOT NULL, alt TEXT NOT NULL, ai INTEGER NOT NULL CHECK(ai IN (0,1)),
                        reserve INTEGER NOT NULL, payload BLOB NOT NULL,
                        CHECK (length(payload)=size), FOREIGN KEY(id) REFERENCES publications(id)
                    )""")
                    self.db.execute("PRAGMA user_version=3")
        except BaseException:
            self.db.close()
            raise

    def close(self):
        self.db.close()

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

    def _row(self, owner, request_id):
        _check(owner, HEX64, "owner")
        _check(request_id, HEX32, "request id")
        row = self.db.execute("SELECT * FROM publications WHERE id=? AND owner=?",
                              (request_id, owner)).fetchone()
        if row is None:
            raise LookupError("publication unavailable")
        return row

    def _view(self, row):
        result = {key: row[key] for key in ("id", "platform", "account", "identity", "body", "due_at",
                 "digest", "state", "created_at", "approved_at", "attempt_at",
                 "reserved_microusd", "remote_id", "reason")}
        image = self._image_row(row["id"], include_payload=False)
        if image is not None:
            result["image"] = self._image_view(image)
        return result

    def _image_row(self, request_id, *, include_payload=True):
        fields = "*" if include_payload else "id,upload_id,sha256,size,width,height,mime,alt,ai,reserve"
        return self.db.execute(f"SELECT {fields} FROM publication_images WHERE id=?", (request_id,)).fetchone()

    @staticmethod
    def _image_view(image):
        return {key: image[key] for key in ("upload_id", "sha256", "size", "width", "height", "mime", "alt", "reserve")} | {"ai": bool(image["ai"])}

    @staticmethod
    def _payload(row):
        return {key: row[key] for key in ("platform", "account", "identity", "body", "due_at")}

    def _verified_image(self, row):
        from social_image import inspect_png, validate_alt
        image = self._image_row(row["id"])
        if image is None:
            if row["digest"] != _digest(self._payload(row)):
                raise ValueError("publication content differs")
            return None
        manifest = inspect_png(image["payload"])
        visible = self._image_view(image)
        if asdict(manifest) != {key: visible[key] for key in asdict(manifest)}:
            raise ValueError("image content differs")
        validate_alt(visible["alt"])
        if row["digest"] != _digest(self._payload(row) | {"image": visible}):
            raise ValueError("image draft differs")
        return manifest, image["payload"], visible

    def reviewed_image(self, owner, request_id):
        """Private review/worker helper only; never return bytes via MCP."""
        return self._verified_image(self._row(owner, request_id))

    def create_image(self, owner, request_id, adapter, body, due_at, upload_id, manifest, blob, alt, ai):
        from social_image import inspect_png, validate_alt
        _check(owner, HEX64, "owner")
        _check(request_id, HEX32, "request id")
        _check(upload_id, HEX32, "upload id")
        _check(adapter.account, SLUG, "account")
        _check(adapter.identity, REMOTE_ID, "account identity")
        if adapter.platform != "x" or type(ai) is not bool or not adapter.image_draft_allowed(self.clock()):
            raise ValueError("image drafts unavailable")
        adapter.validate(body)
        validate_alt(alt)
        actual = inspect_png(blob)
        if actual != manifest:
            raise ValueError("image manifest differs")
        _integer(due_at, "due_at", 1, 2**40)
        if due_at > adapter.image_valid_until:
            raise ValueError("image cost review expires before post")
        visible = asdict(actual) | {"upload_id": upload_id, "alt": alt, "ai": ai, "reserve": adapter.image_reserve}
        payload = dict(platform=adapter.platform, account=adapter.account, identity=adapter.identity, body=body, due_at=due_at, image=visible)
        digest = _digest(payload)
        with self._tx():
            existing = self.db.execute("SELECT * FROM publications WHERE id=?", (request_id,)).fetchone()
            if existing is not None:
                if existing["owner"] != owner or existing["digest"] != digest:
                    raise ValueError("request id unavailable")
                self._verified_image(existing)
                return self._view(existing)
            if self.db.execute("SELECT COUNT(*) FROM publications").fetchone()[0] >= MAX_RECORDS:
                raise ValueError("publication ledger full")
            if self.db.execute("SELECT COALESCE(SUM(size),0) FROM publication_images").fetchone()[0] + actual.size > MAX_IMAGE_BYTES_RETAINED:
                raise ValueError("image ledger full")
            now = self.clock()
            _integer(due_at, "due_at", now, now + MAX_FUTURE)
            self.db.execute("""INSERT INTO publications
                (id,owner,platform,account,identity,body,due_at,digest,created_at,state)
                VALUES (?,?,?,?,?,?,?,?,?, 'draft')""",
                (request_id, owner, adapter.platform, adapter.account, adapter.identity, body, due_at, digest, now))
            self.db.execute("""INSERT INTO publication_images
                (id,upload_id,sha256,size,width,height,mime,alt,ai,reserve,payload) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (request_id, upload_id, manifest.sha256, manifest.size, manifest.width, manifest.height, manifest.mime, alt, int(ai), adapter.image_reserve, blob))
            return self._view(self._row(owner, request_id))

    def create(self, owner, request_id, adapter: Adapter, body, due_at):
        _check(owner, HEX64, "owner")
        _check(request_id, HEX32, "request id")
        _check(adapter.platform, SLUG, "platform")
        _check(adapter.account, SLUG, "account")
        _check(adapter.identity, REMOTE_ID, "account identity")
        _integer(due_at, "due_at", 1, 2**40)
        # No adapter may perform I/O in validate().
        adapter.validate(body)
        payload = dict(platform=adapter.platform, account=adapter.account, identity=adapter.identity, body=body, due_at=due_at)
        digest = _digest(payload)
        with self._tx():
            existing = self.db.execute("SELECT * FROM publications WHERE id=?", (request_id,)).fetchone()
            if existing is not None:
                if existing["owner"] != owner or existing["digest"] != digest:
                    raise ValueError("request id unavailable")
                return self._view(existing)
            if self.db.execute("SELECT COUNT(*) FROM publications").fetchone()[0] >= MAX_RECORDS:
                raise ValueError("publication ledger full")
            now = self.clock()
            _integer(due_at, "due_at", now, now + MAX_FUTURE)
            self.db.execute("""INSERT INTO publications
                (id,owner,platform,account,identity,body,due_at,digest,created_at,state)
                VALUES (?,?,?,?,?,?,?,?,?, 'draft')""",
                (request_id, owner, adapter.platform, adapter.account, adapter.identity, body, due_at, digest, now))
            return self._view(self._row(owner, request_id))

    def status(self, owner, request_id):
        return self._view(self._row(owner, request_id))

    def list(self, owner, limit=50, offset=0):
        _check(owner, HEX64, "owner")
        _integer(limit, "limit", 1, 100)
        _integer(offset, "offset", 0, 1000000)
        return [self._view(row) for row in self.db.execute(
            "SELECT * FROM publications WHERE owner=? ORDER BY created_at DESC,id LIMIT ? OFFSET ?",
            (owner, limit, offset))]

    def approve(self, owner, request_id, digest):
        """Must be called only after independent, explicit owner confirmation."""
        _check(digest, HEX64, "digest")
        with self._tx():
            row = self._row(owner, request_id)
            if row["digest"] != digest or self._verified_image(row) is not None:
                raise ValueError("approval does not match publication or requires browser")
            if row["state"] == "approved":
                return self._view(row)
            if row["state"] != "draft" or self.clock() > row["due_at"] + MAX_LATE:
                raise ValueError("publication cannot be approved")
            self.db.execute("UPDATE publications SET state='approved',approved_at=? WHERE id=?",
                            (self.clock(), request_id))
            return self._view(self._row(owner, request_id))

    def _batch(self, owner, adapter, ids, *, browser=False):
        _check(owner, HEX64, "owner")
        if not isinstance(ids, list) or not 1 <= len(ids) <= MAX_BATCH:
            raise ValueError("invalid batch")
        for request_id in ids:
            _check(request_id, HEX32, "request id")
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate batch item")
        rows = [self._row(owner, request_id) for request_id in sorted(ids)]
        now = self.clock()
        for row in rows:
            if ((row["platform"], row["account"], row["identity"]) !=
                    (adapter.platform, adapter.account, adapter.identity)
                    or row["state"] not in ("draft", "approved")
                    or now > row["due_at"] + MAX_LATE):
                raise ValueError("batch item cannot be approved")
        attachments = [self._verified_image(row) for row in rows]
        if any(image is not None for image in attachments):
            if not browser or len(rows) != 1:
                raise ValueError("image requires single independent browser review")
            visible = attachments[0][2]
            if not adapter.image_publish_allowed(now) or visible["reserve"] != adapter.image_reserve:
                raise ValueError("image activation or cost review unavailable")
        manifest = {"version": 1, "owner": owner,
                    "items": [{"id": row["id"], "digest": row["digest"]} for row in rows]}
        return rows, _digest(manifest), now

    def review_batch(self, owner, adapter, ids):
        """Return the full immutable content and a digest for local human review."""
        with self._tx():
            rows, digest, _ = self._batch(owner, adapter, ids)
            return {"approval_digest": digest, "items": [self._view(row) for row in rows]}

    def approve_batch(self, owner, adapter, ids, digest):
        """Atomic all-or-none approval; must follow explicit local review."""
        _check(digest, HEX64, "approval digest")
        with self._tx():
            rows, expected, now = self._batch(owner, adapter, ids)
            if digest != expected:
                raise ValueError("approval does not match batch")
            for row in rows:
                if row["state"] == "draft":
                    self.db.execute("UPDATE publications SET state='approved',approved_at=? WHERE id=?",
                                    (now, row["id"]))
            return {"approval_digest": digest, "items": [
                self._view(self._row(owner, row["id"])) for row in rows]}

    def _review_record(self, owner, review_id):
        _check(owner, HEX64, "owner")
        _check(review_id, HEX32, "review id")
        row = self.db.execute("SELECT * FROM campaign_reviews WHERE id=? AND owner=?",
                              (review_id, owner)).fetchone()
        if row is None:
            raise LookupError("review unavailable")
        return row

    @staticmethod
    def _review_summary(row):
        return {"id": row["id"], "approval_digest": row["digest"],
                "count": len(json.loads(row["ids"])), "created_at": row["created_at"],
                "expires_at": row["expires_at"], "approved_at": row["approved_at"]}

    def request_review(self, owner, adapter, review_id, ids, profile_digest):
        """MCP may only create a review request; it cannot approve it."""
        _check(review_id, HEX32, "review id")
        _check(profile_digest, HEX64, "profile digest")
        _check(owner, HEX64, "owner")
        if not isinstance(ids, list) or not 1 <= len(ids) <= MAX_BATCH:
            raise ValueError("invalid batch")
        for item in ids:
            _check(item, HEX32, "request id")
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate batch item")
        canonical_ids = json.dumps(sorted(ids), separators=(",", ":"))
        with self._tx():
            existing = self.db.execute("SELECT * FROM campaign_reviews WHERE id=?", (review_id,)).fetchone()
            if existing is not None:
                if ((existing["owner"], existing["ids"], existing["profile_digest"]) !=
                        (owner, canonical_ids, profile_digest)):
                    raise ValueError("review id unavailable")
                return self._review_summary(existing)
            rows, digest, now = self._batch(owner, adapter, ids, browser=True)
            if self.db.execute("SELECT COUNT(*) FROM campaign_reviews").fetchone()[0] >= MAX_REVIEWS:
                raise ValueError("review ledger full")
            if any(row["state"] != "draft" for row in rows):
                raise ValueError("review requires unapproved drafts")
            self.db.execute("""INSERT INTO campaign_reviews
                (id,owner,ids,digest,profile_digest,created_at,expires_at) VALUES (?,?,?,?,?,?,?)""",
                (review_id, owner, canonical_ids, digest, profile_digest, now, now + REVIEW_TTL))
            return self._review_summary(self._review_record(owner, review_id))

    def _pending_review(self, owner, adapter, review_id, profile_digest):
        record = self._review_record(owner, review_id)
        if (record["approved_at"] is not None or self.clock() >= record["expires_at"]
                or record["profile_digest"] != profile_digest):
            raise ValueError("review no longer pending")
        rows, digest, now = self._batch(owner, adapter, json.loads(record["ids"]), browser=True)
        if (not record["created_at"] <= now < record["expires_at"]
                or digest != record["digest"] or any(row["state"] != "draft" for row in rows)):
            raise ValueError("review no longer matches drafts")
        return record, rows, now

    def inspect_review(self, owner, adapter, review_id, profile_digest):
        """Authenticated independent review: return immutable exact content."""
        with self._tx():
            record, rows, _ = self._pending_review(owner, adapter, review_id, profile_digest)
            return self._review_summary(record) | {"items": [self._view(row) for row in rows]}

    def confirm_review(self, owner, adapter, review_id, digest, profile_digest):
        """Call only from the independently authenticated owner review surface.

        Atomic one-use approval and receipt in the same transaction. No provider IO.
        """
        _check(digest, HEX64, "approval digest")
        with self._tx():
            record, rows, now = self._pending_review(owner, adapter, review_id, profile_digest)
            if digest != record["digest"]:
                raise ValueError("review digest mismatch")
            for row in rows:
                self.db.execute("UPDATE publications SET state='approved',approved_at=? WHERE id=?",
                                (now, row["id"]))
            self.db.execute("UPDATE campaign_reviews SET approved_at=? WHERE id=?", (now, review_id))
            return self._review_summary(self._review_record(owner, review_id))

    def reconcile(self, owner, adapter, request_id, digest, remote_id=None):
        """Local operator verified delivery/absence outside the queue.

        The operator must hold the shared publication worker lock. No retry:
        even confirmed absence leaves a terminal receipt and its reservation.
        """
        _check(digest, HEX64, "digest")
        if remote_id is not None:
            _check(remote_id, REMOTE_ID, "remote id")
        with self._tx():
            row = self._row(owner, request_id)
            if (row["digest"] != digest or row["state"] not in ("sending", "uncertain")
                    or (row["platform"], row["account"], row["identity"]) !=
                       (adapter.platform, adapter.account, adapter.identity)):
                raise ValueError("receipt cannot be reconciled")
            state = "published" if remote_id is not None else "failed"
            reason = "operator_confirmed_published" if remote_id is not None else "operator_confirmed_absence"
            self.db.execute("UPDATE publications SET state=?,reason=?,remote_id=? WHERE id=?",
                            (state, reason, remote_id, request_id))
            return self._view(self._row(owner, request_id))

    def cancel(self, owner, request_id):
        with self._tx():
            row = self._row(owner, request_id)
            if row["state"] == "cancelled":
                return self._view(row)
            if row["state"] not in ("draft", "approved"):
                raise ValueError("publication cannot be cancelled")
            self.db.execute("UPDATE publications SET state='cancelled' WHERE id=?", (request_id,))
            return self._view(self._row(owner, request_id))

    def run_one(self, adapter: Adapter, *, owner, monthly_cap_microusd, reserve_per_attempt_microusd):
        """One due, approved publication. No retry on failure or unknown delivery.

        Reservation is a local estimate, not the provider's actual bill. Failed
        and ambiguous attempts keep the reservation. An operator must configure
        a provider-side cap separately. No scheduled item is silently replayed.
        """
        _check(owner, HEX64, "owner")
        _integer(monthly_cap_microusd, "monthly cap", 0, 10**12)
        _integer(reserve_per_attempt_microusd, "attempt reservation", 1, 10**9)
        _check(adapter.platform, SLUG, "platform")
        _check(adapter.account, SLUG, "account")
        _check(adapter.identity, REMOTE_ID, "account identity")
        now = self.clock()
        month = _month(now)
        with self._tx():
            unknown = self.db.execute("""SELECT 1 FROM publications
                WHERE state IN ('sending','uncertain') AND platform=? AND identity=? LIMIT 1""",
                (adapter.platform, adapter.identity)).fetchone()
            if unknown is not None:
                return {"status": "reconciliation_required"}
            self.db.execute("""UPDATE publications SET state='expired',reason='missed_window'
                WHERE state='approved' AND due_at < ? AND owner=? AND platform=? AND account=? AND identity=?""",
                (now - MAX_LATE, owner, adapter.platform, adapter.account, adapter.identity))
            row = self.db.execute("""SELECT * FROM publications WHERE state='approved'
                AND owner=? AND platform=? AND account=? AND identity=? AND due_at<=? ORDER BY due_at,id LIMIT 1""",
                (owner, adapter.platform, adapter.account, adapter.identity, now)).fetchone()
            if row is None:
                return {"status": "idle"}
            image = self._verified_image(row)
            reservation = reserve_per_attempt_microusd
            if image is not None:
                if not adapter.image_publish_allowed(now) or image[2]["reserve"] != adapter.image_reserve:
                    return {"status": "blocked"}
                reservation = adapter.image_reserve
            total = self.db.execute("""SELECT COALESCE(SUM(reserved_microusd),0)
                FROM publications WHERE attempt_month=? AND platform=? AND identity=?""",
                (month, adapter.platform, adapter.identity)).fetchone()[0]
            if total + reservation > monthly_cap_microusd:
                return {"status": "budget_blocked"}
            # Committed before making the external call. Process death leaves a
            # durable 'sending' receipt, never re-selected by any worker.
            self.db.execute("""UPDATE publications SET state='sending',attempt_at=?,
                attempt_month=?,reserved_microusd=? WHERE id=?""",
                (now, month, reservation, row["id"]))
        state, reason, remote = "uncertain", "unknown_delivery", None
        try:
            adapter.validate(row["body"])
            if image is None:
                remote = adapter.publish(row["body"])
            else:
                current = self._verified_image(row)
                if current != image:
                    raise Rejected("image differs from approved content")
                manifest, blob, visible = image
                remote = adapter.publish_image(row["body"], blob, manifest, visible["alt"], visible["ai"], visible["reserve"])
            _check(remote, REMOTE_ID, "remote id")
            state, reason = "published", None
        except Rejected:
            state, reason, remote = "failed", "provider_rejected_or_preflight_failed", None
        except Exception:
            # No exception message/body may enter the operational ledger.
            remote = None
        with self._tx():
            self.db.execute("""UPDATE publications SET state=?,reason=?,remote_id=?
                WHERE id=? AND state='sending'""", (state, reason, remote, row["id"]))
        return {"status": state, "id": row["id"], "remote_id": remote}

