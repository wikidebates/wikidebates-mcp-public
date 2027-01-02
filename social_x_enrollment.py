"""Owner-only web OAuth broker. No publication operation and no token export.

The HTTPS review service authenticates the owner and supplies a session-bound
digest. A separate socket-activated process consumes one grant, journals the
paid attempt before any provider I/O, and writes credentials in an isolated
directory. This module is inert until the operator provisions both services.
"""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import time
from urllib.parse import parse_qsl, urlsplit

from social_private import read_private, write_private_json
from social_publication import HEX64, _digest, _secure_directory
from social_worker import _lock_file
from social_x_oauth import Config, Store, Session, TOKEN_RE, TTL, checked

CREDENTIALS = Path("/var/lib/wikidebates-social-web-credentials")
SOCKET = Path("/run/wikidebates-social-x-enrollment/enroll.sock")
ENROLL = "/x/enroll"
CALLBACK = "/x/callback"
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
        if (not cfg.web or cfg.redirect_uri != self.origin + CALLBACK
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
    from social_x_oauth import SCOPES
    if (set(fields) != {"response_type", "client_id", "redirect_uri", "scope", "state",
                        "code_challenge", "code_challenge_method"}
            or fields["redirect_uri"] != origin + CALLBACK or fields["response_type"] != "code"
            or fields["code_challenge_method"] != "S256"
            or frozenset(fields["scope"].split()) != SCOPES | {"media"}):
        raise ValueError("unreviewed X authorization URL")
    checked(fields["client_id"], TOKEN_RE)
    checked(fields["state"], RANDOM)
    checked(fields["code_challenge"], RANDOM)
    return url


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publication-directory", type=Path, required=True)
    parser.add_argument("--origin", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    # No direct Internet fallback: production broker is AF_UNIX-only.
    if (os.environ.get("WIKIDEBATES_X_RELAY") != "1" or os.getuid() == 0
            or os.environ.get("LISTEN_PID") != str(os.getpid())
            or os.environ.get("LISTEN_FDS") != "1"):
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
    main()
