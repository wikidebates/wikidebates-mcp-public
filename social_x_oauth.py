"""X OAuth 2.0 user enrollment and refresh rotation (owner-only local flow).

No HTTP listener or network activity until an explicit operator command.
Do not expose callbacks to the public internet or pass secrets through MCP.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import fcntl
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time
from urllib.parse import parse_qs, quote, urlencode, urlsplit
from urllib.request import Request, build_opener
from urllib.error import HTTPError

from social_private import read_private, write_private_json
from social_publication import _secure_directory, _secure_file
from social_x import API, REMOTE_ID, transport, x_opener_handlers

SCOPES = frozenset(("tweet.read", "tweet.write", "users.read", "offline.access"))
AUTH = "https://x.com/i/oauth2/authorize"
TOKEN = API + "/2/oauth2/token"
TOKEN_RE = re.compile(r"[A-Za-z0-9._~+/%=\-]{1,4096}\Z")
USERNAME = re.compile(r"[A-Za-z0-9_]{1,15}\Z")
CALLBACK = re.compile(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})/callback\Z")
WEB_CALLBACK = re.compile(r"https://[a-z0-9](?:[a-z0-9-]{0,62})(?:\.[a-z0-9](?:[a-z0-9-]{0,62}))+\/x/callback\Z")
TTL = 300
SKEW = 120


class OAuthBlocked(Exception):
    """Sanitized failure; do not include credentials, replies or redirect URLs."""


def checked(value, pattern):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise OAuthBlocked("invalid OAuth record")
    return value


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class Config:
    def __init__(self, value, *, media=False):
        fields = {"version", "client_id", "client_secret", "redirect_uri", "expected_username"}
        if media:
            fields |= {'media_scope'}
        if (not isinstance(value, dict) or set(value) != fields or type(value['version']) is not int
                or value['version'] not in ((2, 3) if media else (1,))):
            raise OAuthBlocked("invalid OAuth profile")
        self.media = media
        if media and value['media_scope'] not in ('media', 'media.write'):
            raise OAuthBlocked("invalid reviewed media scope")
        self.scopes = SCOPES | {value['media_scope']} if media else SCOPES
        self.client_id = checked(value["client_id"], TOKEN_RE)
        self.client_secret = value["client_secret"]
        if self.client_secret is not None:
            checked(self.client_secret, TOKEN_RE)
        self.web = media and value["version"] == 3
        self.redirect_uri = checked(value["redirect_uri"], WEB_CALLBACK if self.web else CALLBACK)
        self.port = None if self.web else int(CALLBACK.fullmatch(self.redirect_uri)[1])
        if not self.web and not 1024 <= self.port <= 65535:
            raise OAuthBlocked("invalid callback port")
        self.username = checked(value["expected_username"], USERNAME)
        # Bind tokens to this exact app configuration, not to an arbitrary input.
        self.binding = hashlib.sha256(json.dumps([self.client_id, self.redirect_uri,
            self.username.lower(), self.client_secret is not None],
            separators=(",", ":")).encode()).hexdigest()
        if media:
            self.binding = hashlib.sha256(json.dumps([self.binding, sorted(self.scopes)], separators=(",", ":")).encode()).hexdigest()

    @classmethod
    def load(cls, directory, *, media=False):
        name = 'x-oauth-media.local.json' if media else 'x-oauth.local.json'
        return cls(json.loads(read_private(directory / name)), media=media)


class Session:
    def __init__(self, config, clock=time.monotonic):
        self.config = config
        self.clock = clock
        self.expires = clock() + TTL
        self.state = secrets.token_urlsafe(32)
        self.verifier = secrets.token_urlsafe(48)
        self.used = False

    def url(self):
        challenge = b64url(hashlib.sha256(self.verifier.encode("ascii")).digest())
        return AUTH + "?" + urlencode({
            "response_type": "code", "client_id": self.config.client_id,
            "redirect_uri": self.config.redirect_uri, "scope": " ".join(sorted(self.config.scopes)),
            "state": self.state, "code_challenge": challenge, "code_challenge_method": "S256",
        }, quote_via=quote)

    def consume(self, target):
        if self.used or self.clock() > self.expires or not isinstance(target, str) or len(target) > 8192:
            raise OAuthBlocked("authorization expired or already used")
        parsed = urlsplit(target)
        if parsed.scheme or parsed.netloc or parsed.path != "/callback" or parsed.fragment:
            raise OAuthBlocked("unexpected callback")
        try:
            data = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=8)
        except ValueError:
            raise OAuthBlocked("invalid callback") from None
        if set(data) not in ({"state", "code"}, {"state", "error"}, {"state", "error", "error_description"}):
            raise OAuthBlocked("invalid callback")
        if any(len(values) != 1 for values in data.values()):
            raise OAuthBlocked("invalid callback")
        state = data["state"][0]
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", state) or not hmac.compare_digest(state, self.state):
            raise OAuthBlocked("authorization state mismatch")
        self.used = True
        if "error" in data:
            raise OAuthBlocked("authorization declined")
        return {"grant_type": "authorization_code", "code": checked(data["code"][0], TOKEN_RE),
                "redirect_uri": self.config.redirect_uri, "code_verifier": self.verifier}


def token_request(config, form):
    keys = set(form)
    if (form.get("grant_type") == "authorization_code" and
            keys == {"grant_type", "code", "redirect_uri", "code_verifier"}):
        if form["redirect_uri"] != config.redirect_uri:
            raise OAuthBlocked("callback mismatch")
    elif not (form.get("grant_type") == "refresh_token" and keys == {"grant_type", "refresh_token"}):
        raise OAuthBlocked("unsupported token request")
    data = dict(form, client_id=config.client_id)
    headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
    if config.client_secret is not None:
        raw = (config.client_id + ":" + config.client_secret).encode("ascii")
        headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
    req = Request(TOKEN, data=urlencode(data).encode("ascii"), method="POST", headers=headers)
    try:
        with build_opener(*x_opener_handlers()).open(req, timeout=15) as result:
            if result.status != 200:
                raise OAuthBlocked("token request rejected")
            raw = result.read(32769)
            if len(raw) > 32768:
                raise OAuthBlocked("invalid token response")
            data = json.loads(raw)
    except HTTPError as exc:
        exc.close()
        raise OAuthBlocked("token request rejected") from None
    except Exception:
        raise OAuthBlocked("token exchange unavailable") from None
    if not isinstance(data, dict):
        raise OAuthBlocked("invalid token response")
    return data


def parse_tokens(raw, now, prior_scope=None, expected_scopes=SCOPES):
    if not isinstance(raw, dict) or str(raw.get("token_type", "")).lower() != "bearer":
        raise OAuthBlocked("invalid token response")
    access = checked(raw.get("access_token"), TOKEN_RE)
    refresh = checked(raw.get("refresh_token"), TOKEN_RE)
    scope = raw.get("scope", prior_scope)
    if not isinstance(scope, str) or frozenset(scope.split()) != expected_scopes:
        raise OAuthBlocked("incorrect scopes")
    duration = raw.get("expires_in")
    if type(duration) is not int or not SKEW < duration <= 86400 * 365:
        raise OAuthBlocked("invalid token expiry")
    return {"access_token": access, "refresh_token": refresh,
            "scope": " ".join(sorted(expected_scopes)), "expires_at": now + duration}


class Store:
    def __init__(self, directory, config, clock=lambda: int(time.time()),
                 exchange=token_request, identity=transport):
        self.directory = Path(directory).absolute()
        _secure_directory(self.directory)
        self.path = self.directory / ("x-oauth-media.tokens.json" if config.media else "x-oauth.tokens.json")
        self.config = config
        self.clock = clock
        self.exchange = exchange
        self.identity = identity

    @contextmanager
    def lock(self):
        path = self.directory / ("x-oauth-media.lock" if self.config.media else "x-oauth.lock")
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            s = os.fstat(fd)
            if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid()
                    or stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1):
                raise OAuthBlocked("unsafe OAuth lock")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)

    def enroll(self, form, *, replace=False, expected_uid=None):
        with self.lock():
            existing = None
            if os.path.lexists(self.path):
                if not replace:
                    raise OAuthBlocked("authorization already exists; explicit replacement required")
                existing = json.loads(read_private(self.path, 32768))
                if (not isinstance(existing, dict) or existing.get("binding") != self.config.binding):
                    raise OAuthBlocked("existing app binding differs")
                checked(existing.get("user_id"), REMOTE_ID)
            tokens = parse_tokens(self.exchange(self.config, form), self.clock(), expected_scopes=self.config.scopes)
            # Verify handle and immutable provider identity before persistence.
            try:
                result = self.identity("GET", "/2/users/me", tokens["access_token"])
                if result.get("errors"):
                    raise OAuthBlocked("ambiguous account verification")
                data = result["data"]
                uid = checked(data["id"], REMOTE_ID)
                user = checked(data["username"], USERNAME)
                if (user.lower() != self.config.username.lower()
                        or (expected_uid is not None and uid != checked(expected_uid, REMOTE_ID))):
                    raise OAuthBlocked("wrong account")
            except Exception:
                raise OAuthBlocked("account verification failed") from None
            if existing is not None and existing.get("user_id") != uid:
                raise OAuthBlocked("existing identity differs")
            write_private_json(self.path, {"version": 1, "state": "ready", "binding": self.config.binding,
                "user_id": uid, "username": user, **tokens})
            return {"status": "authorized", "user_id": uid, "username": user}

    def _record(self, uid):
        checked(uid, REMOTE_ID)
        row = json.loads(read_private(self.path, 32768))
        if (not isinstance(row, dict) or row.get("version") != 1
                or row.get("state") != "ready" or row.get("binding") != self.config.binding
                or row.get("user_id") != uid or not isinstance(row.get("username"), str)
                or row["username"].lower() != self.config.username.lower()):
            raise OAuthBlocked("authorization unavailable or requires re-enrollment")
        checked(row.get("access_token"), TOKEN_RE)
        checked(row.get("refresh_token"), TOKEN_RE)
        if (type(row.get("expires_at")) is not int or row.get("scope") != " ".join(sorted(self.config.scopes))):
            raise OAuthBlocked("invalid token record")
        return row

    def token_for(self, uid):
        with self.lock():
            row = self._record(uid)
            now = self.clock()
            if now + SKEW < row["expires_at"]:
                return row["access_token"]
            # Before the irreversible refresh request, persist an unresolved
            # marker. A crash or ambiguous response cannot reuse the old refresh
            # token: an operator must re-enroll. This is intentionally fail-closed.
            write_private_json(self.path, {
                "version": 1, "state": "refreshing", "binding": self.config.binding,
                "user_id": uid, "username": row["username"],
            })
            try:
                tokens = parse_tokens(self.exchange(self.config, {
                    "grant_type": "refresh_token", "refresh_token": row["refresh_token"],
                }), self.clock(), prior_scope=row["scope"], expected_scopes=self.config.scopes)
                write_private_json(self.path, {
                    "version": 1, "state": "ready", "binding": self.config.binding,
                    "user_id": uid, "username": row["username"], **tokens,
                })
                return tokens["access_token"]
            except Exception:
                raise OAuthBlocked("refresh outcome unresolved; re-enrollment required") from None


def receive(session):
    """One loopback-only browser callback. Response never contains a code."""
    if session.config.web:
        raise OAuthBlocked("web profile requires browser enrollment")
    captured = []
    errors = []

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(3)

        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.headers.get("Host") != f"127.0.0.1:{session.config.port}":
                self.send_error(400)
                return
            try:
                form = session.consume(self.path)
            except OAuthBlocked:
                if session.used:
                    errors.append(True)
                self.send_error(400, "Authorization not accepted.")
                return
            captured.append(form)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(b"Callback received. Return to your local authorization terminal.")

    class QuietServer(HTTPServer):
        def handle_error(self, request, client_address):
            # Never log callback URLs, authorization codes or stack traces.
            pass

    with QuietServer(("127.0.0.1", session.config.port), Handler) as server:
        server.timeout = 1
        print("Open this URL in your trusted browser:", file=sys.stderr)
        print(session.url(), file=sys.stderr, flush=True)
        while not captured and not errors and session.clock() <= session.expires:
            server.handle_request()
    if len(captured) != 1:
        raise OAuthBlocked("authorization not completed")
    return captured[0]


def main():
    parser = argparse.ArgumentParser(description="Local owner-only X authorization")
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--replace", action="store_true", help="explicit re-enrollment of same account")
    parser.add_argument("--media", action="store_true", help="choose separate reviewed media authorization profile")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        directory = args.directory.absolute()
        config = Config.load(directory, media=args.media)
        store = Store(directory, config)
        if os.path.lexists(store.path) and not args.replace:
            raise OAuthBlocked("authorization already exists")
        form = receive(Session(config))
        result = store.enroll(form, replace=args.replace)
        print(json.dumps(result))
        return 0
    except Exception:
        print('{"status":"blocked","reason":"authorization_not_completed"}', file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

