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
import socket
import struct
import sys
import time
from urllib.parse import parse_qs, parse_qsl, quote, urlencode, urlsplit
from urllib.request import Request, build_opener
from urllib.error import HTTPError

from social_private import read_private, write_private_json
from social_publication import HEX64, _digest, _secure_directory, _secure_file
from social_worker import _lock_file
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

# Owner-only browser OAuth broker. Separate unprivileged process; no token export.
CREDENTIALS = Path("/var/lib/wikidebates-social-web-credentials")
SOCKET = Path("/run/wikidebates-social-x-enrollment/enroll.sock")
ENROLL = "/x/enroll"
WEB_CALLBACK_PATH = "/x/callback"
PURPOSE = "x-media-enrollment-v1"
RANDOM = re.compile(r"[A-Za-z0-9_-]{43}\Z")
LIMIT = 16384
# Review and publisher have the same legacy UID. Root MUST isolate this socket
# from gateway and publisher and the credential directory from gateway/review.
# Socket activation supplies a root-owned listener, not a configurable host.


def _strict_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _hash(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def browser_binding(session, auth_binding):
    return _digest({"purpose": PURPOSE, "session": checked(session, RANDOM),
                    "auth": checked(auth_binding, HEX64)})


def csrf_token(session, auth_binding, key):
    return hmac.new(bytes.fromhex(checked(key, HEX64)),
                    browser_binding(session, auth_binding).encode("ascii"),
                    hashlib.sha256).hexdigest()


def callback_fields(query):
    if not isinstance(query, str) or not 1 <= len(query) <= 8192:
        raise ValueError("invalid X callback")
    fields = _strict_pairs(parse_qsl(query, strict_parsing=True, keep_blank_values=True, max_num_fields=4))
    if set(fields) not in ({"state", "code"}, {"state", "error"},
                           {"state", "error", "error_description"}):
        raise ValueError("invalid X callback")
    checked(fields["state"], RANDOM)
    if "code" in fields:
        checked(fields["code"], TOKEN_RE)
    # Error details never traverse the socket or get stored.
    return {"state": fields["state"], "code": fields.get("code")}


class Broker:
    def __init__(self, directory, publication, origin, *, clock=lambda: int(time.time()),
                 store_factory=Store):
        self.directory = Path(directory).absolute()
        _secure_directory(self.directory)
        self.publication = publication
        self.origin = origin
        self.clock = clock
        self.store_factory = store_factory
        self.record = self.directory / "web-enrollment.json"

    def profile(self):
        publication = self.publication()
        # This one-time operation is allowed only with publication held and
        # the owner's explicitly provisioned initial budget. No activation.
        if (publication["version"] != 2 or publication["enabled"] is not False
                or publication["image"]["enabled"] is not False
                or publication["monthly_cap_microusd"] != 1000000
                or publication["image"]["reserve_microusd"] != 1000000
                or publication["image"]["cost_reviewed_until"] <= self.clock()):
            raise ValueError("enrollment not enabled")
        cfg = Config.load(self.directory, media=True)
        if (not cfg.web or cfg.redirect_uri != self.origin + WEB_CALLBACK_PATH
                or "media" not in cfg.scopes):
            raise ValueError("unreviewed callback")
        store = self.store_factory(self.directory, cfg)
        binding = _digest({"publication": publication, "oauth": cfg.binding,
                           "origin": self.origin, "purpose": PURPOSE})
        return publication, cfg, store, binding

    def dispatch(self, request):
        if not isinstance(request, dict) or request.get("operation") not in ("begin", "complete"):
            raise ValueError("unsupported operation")
        op = request["operation"]
        required = {"operation", "browser"} | ({"state", "code"} if op == "complete" else set())
        if set(request) != required:
            raise ValueError("invalid enrollment request")
        browser = checked(request["browser"], HEX64)
        with _lock_file(self.directory, "web-enrollment.lock"):
            publication, cfg, store, binding = self.profile()
            old = json.loads(read_private(self.record, 32768)) if os.path.lexists(self.record) else None
            if os.path.lexists(store.path):
                # No replacement, refresh, or second paid request. Identity
                # is verified locally against the immutable configured ID.
                store._record(publication["x_user_id"])
                if op != "begin":
                    raise ValueError("grant already consumed")
                return {"status": "authorized"}
            if op == "begin":
                if old is not None and (old["status"] not in ("pending", "declined")
                    or (old["status"] == "pending" and self.clock() < old["expires"])):
                    raise ValueError("previous grant unresolved")
                grant = Session(cfg)
                write_private_json(self.record, {"status": "pending", "binding": binding,
                    "browser": browser, "state_hash": _hash(grant.state), "verifier": grant.verifier,
                    "created": self.clock(), "expires": self.clock() + TTL})
                return {"status": "pending", "url": grant.url()}
            state = checked(request["state"], RANDOM)
            code = request["code"]
            if code is not None:
                checked(code, TOKEN_RE)
            if (old is None or old["status"] != "pending"
                    or not old["created"] <= self.clock() < old["expires"]
                    or not hmac.compare_digest(old["state_hash"], _hash(state))
                    or not hmac.compare_digest(old["browser"], browser)
                    or not hmac.compare_digest(old["binding"], binding)):
                raise ValueError("invalid or expired grant")
            # Consume before external requests. A crash or uncertain provider
            # result blocks further attempts; requires explicit owner review.
            write_private_json(self.record, {"status": "attempted" if code else "declined",
                                             "binding": binding, "at": self.clock()})
            if code is None:
                return {"status": "declined"}
            form = {"grant_type": "authorization_code", "code": code,
                    "redirect_uri": cfg.redirect_uri, "code_verifier": old["verifier"]}
            store.enroll(form, expected_uid=publication["x_user_id"])
            write_private_json(self.record, {"status": "authorized", "binding": binding,
                                             "at": self.clock()})
            return {"status": "authorized"}


def _line(conn):
    buf = bytearray()
    while len(buf) <= LIMIT:
        block = conn.recv(min(4096, LIMIT + 1 - len(buf)))
        if not block:
            break
        buf.extend(block)
        if b"\n" in buf:
            if not buf.endswith(b"\n") or buf.count(b"\n") != 1:
                raise ValueError("invalid socket framing")
            return json.loads(buf[:-1], object_pairs_hook=_strict_pairs)
    raise ValueError("incomplete socket request")


def _send(conn, data):
    raw = json.dumps(data, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")+b"\n"
    if len(raw) > LIMIT:
        raise ValueError("socket request too large")
    conn.sendall(raw)


def checked_socket():
    for parent in SOCKET.parents:
        mode = parent.lstat()
        if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != 0 or mode.st_mode & 0o022:
            raise PermissionError("unsafe enrollment socket directory")
    s = SOCKET.lstat()
    if (not stat.S_ISSOCK(s.st_mode) or s.st_uid != 0
            or s.st_gid != os.getgid() or stat.S_IMODE(s.st_mode) != 0o660):
        raise PermissionError("unsafe enrollment socket")
    return str(SOCKET)


class BrowserBroker:
    def available(self):
        try:
            checked_socket()
            return True
        except (OSError, ValueError):
            return False

    def request(self, data):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(22)
            conn.connect(checked_socket())
            _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != 0:
                raise PermissionError("untrusted enrollment broker")
            _send(conn, data)
            result = _line(conn)
        if not isinstance(result, dict):
            raise ValueError("invalid broker response")
        return result


def authorization_url(result, origin):
    if set(result) != {"status", "url"} or result["status"] != "pending":
        raise ValueError("invalid enrollment URL")
    url = result["url"]
    if (not isinstance(url, str) or not 1 <= len(url) <= 4096
            or any(ord(char) < 33 or ord(char) > 126 for char in url)):
        raise ValueError("invalid enrollment URL")
    parsed = urlsplit(url)
    if (parsed.scheme, parsed.netloc, parsed.path, parsed.fragment) != ("https", "x.com", "/i/oauth2/authorize", ""):
        raise ValueError("untrusted authorization URL")
    fields = _strict_pairs(parse_qsl(parsed.query, strict_parsing=True, keep_blank_values=True, max_num_fields=7))
    if (set(fields) != {"response_type", "client_id", "redirect_uri", "scope", "state",
                        "code_challenge", "code_challenge_method"}
            or fields["redirect_uri"] != origin + WEB_CALLBACK_PATH or fields["response_type"] != "code"
            or fields["code_challenge_method"] != "S256"
            or frozenset(fields["scope"].split()) != SCOPES | {"media"}):
        raise ValueError("unreviewed X authorization URL")
    checked(fields["client_id"], TOKEN_RE)
    checked(fields["state"], RANDOM)
    checked(fields["code_challenge"], RANDOM)
    return url


def broker_main():
    parser = argparse.ArgumentParser(description="Owner-only web OAuth broker")
    parser.add_argument("--publication-directory", type=Path, required=True)
    parser.add_argument("--origin", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    # No direct Internet fallback: production broker is AF_UNIX-only.
    if (os.environ.get("WIKIDEBATES_X_RELAY") != "1" or os.getuid() == 0
            or os.environ.get("LISTEN_PID") != str(os.getpid())
            or os.environ.get("LISTEN_FDS") != "1"
            or os.environ.get("LISTEN_FDNAMES") != "enrollment"):
        raise SystemExit(1)
    from social_cli import configuration
    broker = Broker(CREDENTIALS, lambda: configuration(args.publication_directory)[0], args.origin)
    with socket.socket(fileno=3) as listener:
        if listener.family != socket.AF_UNIX or listener.getsockname() != str(SOCKET):
            raise SystemExit(1)
        while True:
            conn, _ = listener.accept()
            with conn:
                try:
                    conn.settimeout(3)
                    _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    if uid != os.getuid():
                        raise PermissionError("wrong broker client")
                    result = broker.dispatch(_line(conn))
                except Exception:
                    result = {"status": "blocked"}
                try:
                    _send(conn, result)
                except (OSError, ValueError):
                    pass

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--web-broker":
        del sys.argv[1]
        sys.exit(broker_main())
    sys.exit(main())
