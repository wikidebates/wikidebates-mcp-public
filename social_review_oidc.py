"""Owner-only Auth0 login for the independent review surface.

Only the wrapped WSGI factory may be mounted. No API accepts MCP bearer
tokens; identity is injected internally solely after validating a dedicated
Auth0 interactive client's signed ID token and a short local browser session.
No provider publication privileges, access token or refresh token is retained.
"""
from contextlib import contextmanager
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from urllib.parse import parse_qsl, quote_plus, urlencode
from urllib.request import Request, build_opener
from urllib.error import HTTPError

import jwt

from social_private import read_private
from social_publication import Queue, _secure_directory, _secure_file, _digest
from social_review import (PATH, HEADERS, _strict_pairs, create_app, document,
                           fail, profile_digest, reply, review_configuration)
from social_x import NoRedirect
from social_x_oauth import (BrowserBroker, ENROLL as X_ENROLL, WEB_CALLBACK_PATH as X_CALLBACK,
                                  PURPOSE as X_PURPOSE, browser_binding, csrf_token,
                                  callback_fields as x_callback_fields, authorization_url)
from html import escape

ISSUER = re.compile(r"https://[a-z0-9-]+(?:\.[a-z0-9-]+)*\.auth0\.com/\Z")
CLIENT = re.compile(r"[A-Za-z0-9_-]{1,255}\Z")
SECRET = re.compile(r"[A-Za-z0-9._~+%/=-]{16,512}\Z")
CODE = re.compile(r"[A-Za-z0-9._~-]{1,2048}\Z")
RANDOM = re.compile(r"[A-Za-z0-9_-]{43}\Z")
KID = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
LOGIN_COOKIE = "__Host-wd-review-login"
SESSION_COOKIE = "__Host-wd-review-session"
LOGIN_TTL = 300
SESSION_TTL = 600
MAX_AUTH_AGE = 600
MAX_RECORDS = 100
CALLBACK = "/auth/callback"


def hash_value(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def checked(value, pattern):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError("invalid review authentication")
    return value


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def auth_configuration(directory, review):
    cfg = json.loads(read_private(directory / "social-review-oidc.local.json"),
                     object_pairs_hook=_strict_pairs)
    fields = {"version", "enabled", "issuer", "client_id", "client_secret", "mcp_client_id"}
    if (not isinstance(cfg, dict) or set(cfg) != fields or type(cfg["version"]) is not int
            or cfg["version"] != 1 or cfg["enabled"] is not True):
        raise ValueError("review authentication disabled")
    checked(cfg["issuer"], ISSUER)
    checked(cfg["client_id"], CLIENT)
    checked(cfg["mcp_client_id"], CLIENT)
    checked(cfg["client_secret"], SECRET)
    if (cfg["client_id"] == cfg["mcp_client_id"] or len(set(cfg["client_secret"])) < 8
            or cfg["client_secret"] == "replace-locally-with-real-secret"):
        raise ValueError("dedicated confidential client required")
    return cfg | {"redirect_uri": review["origin"] + CALLBACK}


def auth_binding(cfg, review, publication):
    # Private binding is never returned, and rotation invalidates old sessions.
    return _digest({"version": 1, "identity": cfg, "review_profile": profile_digest(publication, review),
                    "csrf_key_hash": hash_value(review["csrf_key"])})


class AuthStore:
    """Bounded owner-only SQLite login/session records. Never stores ID/access tokens."""

    def __init__(self, directory, clock):
        directory = Path(directory).absolute()
        _secure_directory(directory)
        path = directory / "review-auth.sqlite3"
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        _secure_file(path)
        for suffix in ("-journal", "-wal", "-shm"):
            side = Path(str(path) + suffix)
            if os.path.lexists(side):
                _secure_file(side)
        self.clock = clock
        self.db = sqlite3.connect(path, isolation_level=None, timeout=5)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA secure_delete=ON")
            with self.tx():
                version = self.db.execute("PRAGMA user_version").fetchone()[0]
                if version == 0:
                    self.db.execute("""CREATE TABLE logins(
                        cookie_hash TEXT PRIMARY KEY, state_hash TEXT NOT NULL, nonce TEXT NOT NULL,
                        verifier TEXT NOT NULL, review_id TEXT NOT NULL, binding TEXT NOT NULL,
                        created INTEGER NOT NULL, expires INTEGER NOT NULL)""")
                    self.db.execute("""CREATE TABLE sessions(
                        cookie_hash TEXT PRIMARY KEY, subject TEXT NOT NULL,
                        review_id TEXT NOT NULL, binding TEXT NOT NULL,
                        created INTEGER NOT NULL, expires INTEGER NOT NULL)""")
                    self.db.execute("PRAGMA user_version=1")
                elif version != 1:
                    raise ValueError("unsupported auth store")
        except BaseException:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    @contextmanager
    def tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.rollback()
            raise
        self.db.commit()

    def prune(self, now):
        for table in ("logins", "sessions"):
            self.db.execute(f"DELETE FROM {table} WHERE expires<=? OR created>?", (now, now))

    def begin(self, review_id, binding, old_cookie=None):
        now = self.clock()
        login_cookie, state, nonce = (secrets.token_urlsafe(32) for _ in range(3))
        verifier = secrets.token_urlsafe(48)
        with self.tx():
            self.prune(now)
            if old_cookie:
                self.db.execute("DELETE FROM logins WHERE cookie_hash=?", (hash_value(old_cookie),))
            if self.db.execute("SELECT COUNT(*) FROM logins").fetchone()[0] >= MAX_RECORDS:
                raise ValueError("login capacity")
            self.db.execute("INSERT INTO logins VALUES (?,?,?,?,?,?,?,?)",
                (hash_value(login_cookie), hash_value(state), nonce, verifier, review_id, binding,
                 now, now + LOGIN_TTL))
        return login_cookie, state, nonce, verifier

    def consume(self, login_cookie, state, binding):
        checked(login_cookie, RANDOM)
        checked(state, RANDOM)
        now = self.clock()
        with self.tx():
            row = self.db.execute("SELECT * FROM logins WHERE cookie_hash=?",
                                  (hash_value(login_cookie),)).fetchone()
            if (row is None or not row["created"] <= now < row["expires"]
                    or not hmac.compare_digest(row["state_hash"], hash_value(state))
                    or not hmac.compare_digest(row["binding"], binding)):
                raise ValueError("invalid login")
            # Commit consumption before the token request. Replay and parallel
            # callbacks cannot exchange this code again.
            self.db.execute("DELETE FROM logins WHERE cookie_hash=?", (hash_value(login_cookie),))
            return dict(row)

    def issue(self, subject, review_id, binding, token_exp, auth_time, expires_at):
        now = self.clock()
        expiration = min(now + SESSION_TTL, token_exp, auth_time + MAX_AUTH_AGE, expires_at)
        if expiration <= now:
            raise ValueError("review session expired")
        raw = secrets.token_urlsafe(32)
        with self.tx():
            self.prune(now)
            if self.db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] >= MAX_RECORDS:
                raise ValueError("session capacity")
            self.db.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?)",
                            (hash_value(raw), subject, review_id, binding, now, expiration))
        return raw, expiration - now

    def authenticate(self, cookie, review_id, binding):
        if not cookie:
            return None
        checked(cookie, RANDOM)
        row = self.db.execute("SELECT * FROM sessions WHERE cookie_hash=?",
                              (hash_value(cookie),)).fetchone()
        if (row is None or not row["created"] <= self.clock() < row["expires"]
                or row["review_id"] != review_id or not hmac.compare_digest(row["binding"], binding)):
            return None
        return row["subject"]

    def revoke(self, cookie):
        if cookie:
            with self.tx():
                self.db.execute("DELETE FROM sessions WHERE cookie_hash=?", (hash_value(cookie),))


def cookies(environ):
    # Strictly parse our own cookies, not arbitrary supplied identity headers.
    raw = environ.get("HTTP_COOKIE", "")
    if not isinstance(raw, str) or len(raw) > 8192:
        raise ValueError("invalid cookie")
    found = {}
    for part in raw.split(";"):
        name, sep, value = part.strip().partition("=")
        if name in (LOGIN_COOKIE, SESSION_COOKIE):
            if not sep or name in found:
                raise ValueError("duplicate auth cookie")
            found[name] = checked(value, RANDOM)
    return found


def cookie_header(name, value, age):
    return ("Set-Cookie", f"{name}={value}; Path=/; Max-Age={age}; Secure; HttpOnly; SameSite=Lax")


def redirect(start_response, location, extra):
    body = document("Redirection sécurisée", "<p>Continuez dans votre navigateur.</p>")
    start_response("303 See Other", HEADERS + [("Location", location),
                   ("Content-Length", str(len(body)))] + extra)
    return [body]


def fetch_json(request, limit=65536):
    try:
        # Fixed Auth0 endpoint, normal TLS verification and no HTTP redirects.
        with build_opener(NoRedirect()).open(request, timeout=12) as result:
            if result.status != 200:
                raise ValueError("identity exchange rejected")
            raw = result.read(limit + 1)
            if len(raw) > limit:
                raise ValueError("identity response too large")
            data = json.loads(raw, object_pairs_hook=_strict_pairs)
            if not isinstance(data, dict):
                raise ValueError("invalid identity response")
            return data
    except HTTPError as exc:
        exc.close()
        raise ValueError("identity exchange rejected") from None
    except Exception:
        raise ValueError("identity exchange unavailable") from None


def exchange_code(cfg, code, verifier):
    auth = base64.b64encode((quote_plus(cfg["client_id"]) + ":" +
                             quote_plus(cfg["client_secret"])).encode("ascii")).decode("ascii")
    form = urlencode({"grant_type": "authorization_code", "code": checked(code, CODE),
                      "redirect_uri": cfg["redirect_uri"], "code_verifier": verifier}).encode("ascii")
    data = fetch_json(Request(cfg["issuer"] + "oauth/token", data=form, method="POST",
        headers={"Authorization": "Basic " + auth, "Accept": "application/json",
                 "Content-Type": "application/x-www-form-urlencoded"}))
    token = data.get("id_token")
    if not isinstance(token, str) or not 1 <= len(token) <= 16384 or "refresh_token" in data:
        raise ValueError("unexpected identity response")
    # Access token, if returned for openid, is deliberately discarded.
    return token


def jwks(cfg):
    return fetch_json(Request(cfg["issuer"] + ".well-known/jwks.json", method="GET",
                              headers={"Accept": "application/json"}))


def verify_identity(token, cfg, review, nonce, clock, fetch_keys=jwks):
    if not isinstance(token, str) or not 1 <= len(token) <= 16384:
        raise ValueError("invalid ID token")
    header = jwt.get_unverified_header(token)
    # Never accept a key, algorithm or remote key URI supplied by the token.
    if header.get("alg") != "RS256" or any(k in header for k in ("jku", "jwk", "x5u", "crit")):
        raise ValueError("unsupported token header")
    kid = checked(header.get("kid"), KID)
    keys = fetch_keys(cfg).get("keys")
    if not isinstance(keys, list) or not 1 <= len(keys) <= 20 or any(not isinstance(k, dict) for k in keys):
        raise ValueError("invalid identity keys")
    matches = [k for k in keys if k.get("kid") == kid]
    if len(matches) != 1:
        raise ValueError("identity key unavailable")
    key = matches[0]
    if (key.get("kty") != "RSA" or key.get("alg", "RS256") != "RS256"
            or key.get("use", "sig") != "sig" or "d" in key):
        raise ValueError("unexpected identity key")
    public_key = jwt.PyJWK.from_dict(key, algorithm="RS256").key
    if public_key.key_size < 2048:
        raise ValueError("weak identity key")
    claims = jwt.decode(token, public_key, algorithms=["RS256"], audience=cfg["client_id"],
                        issuer=cfg["issuer"], leeway=10, options={
                            "require": ["iss", "aud", "exp", "iat", "sub", "nonce", "auth_time"],
                            "strict_aud": True})
    now = clock()
    for claim in ("exp", "iat", "auth_time"):
        if type(claims[claim]) is not int:
            raise ValueError("invalid identity timestamp")
    subject = claims["sub"]
    if (not isinstance(subject, str) or not 1 <= len(subject) <= 1024
            or not hmac.compare_digest(hash_value(subject), review["subject_sha256"])
            or not isinstance(claims["nonce"], str) or not hmac.compare_digest(claims["nonce"], nonce)
            or claims["aud"] != cfg["client_id"] or claims.get("azp", cfg["client_id"]) != cfg["client_id"]
            or not now - LOGIN_TTL <= claims["iat"] <= now + 10
            or not now - MAX_AUTH_AGE < claims["auth_time"] <= now + 10
            or claims["exp"] <= now or claims["auth_time"] > claims["iat"] + 10):
        raise ValueError("identity not authorized")
    return subject, claims["exp"], claims["auth_time"]


def callback_fields(query, cfg):
    if not isinstance(query, str) or not 1 <= len(query) <= 4096:
        raise ValueError("invalid callback")
    fields = _strict_pairs(parse_qsl(query, strict_parsing=True, keep_blank_values=True, max_num_fields=4))
    if "iss" in fields and fields.pop("iss") != cfg["issuer"]:
        raise ValueError("wrong identity issuer")
    if set(fields) not in ({"state", "code"}, {"state", "error"}, {"state", "error", "error_description"}):
        raise ValueError("invalid callback")
    checked(fields["state"], RANDOM)
    if "code" in fields:
        checked(fields["code"], CODE)
    return fields


def pending_review(directory, publication, adapter, review, review_id, clock):
    # Verify a real pending campaign without exposing its contents before auth.
    queue = Queue(directory, clock)
    try:
        return queue.inspect_review(publication["owner"], adapter, review_id,
                                    profile_digest(publication, review))
    finally:
        queue.close()


def create_authenticated_app(directory, *, clock=lambda: int(time.time()),
                             exchange=exchange_code, fetch_keys=jwks, enrollment=None):
    """The sole publicly mountable candidate behind dedicated HTTPS.

    The private reverse proxy must isolate the upstream Unix socket, enforce
    exact host/TLS, remove untrusted forwarded headers and suppress access
    logging of authorization callbacks/cookies. No dev server is started.
    """
    directory = Path(directory).absolute()
    review_app = create_app(directory)
    enrollment = BrowserBroker() if enrollment is None else enrollment

    def application(environ, start_response):
        store = None
        try:
            from social_cli import configuration
            review = review_configuration(directory)
            cfg = auth_configuration(directory, review)
            publication, adapter = configuration(directory)
            if (environ.get("wsgi.url_scheme") != "https"
                    or environ.get("HTTP_HOST") != review["origin"].removeprefix("https://")
                    or environ.get("SCRIPT_NAME", "") != ""):
                return fail(start_response)
            method = environ.get("REQUEST_METHOD")
            path = environ.get("PATH_INFO", "")
            query = environ.get("QUERY_STRING", "")
            supplied = cookies(environ)
            binding = auth_binding(cfg, review, publication)
            store = AuthStore(directory, clock)
            if path == CALLBACK and method == "GET":
                fields = callback_fields(query, cfg)
                login = store.consume(supplied.get(LOGIN_COOKIE), fields["state"], binding)
                if "code" not in fields:
                    return fail(start_response)
                web_enrollment = login["review_id"] == X_PURPOSE
                if web_enrollment:
                    if not enrollment.available() or publication["enabled"]:
                        return fail(start_response)
                    expires_at = clock() + SESSION_TTL
                else:
                    receipt = pending_review(directory, publication, adapter, review, login["review_id"], clock)
                    expires_at = receipt["expires_at"]
                token = exchange(cfg, fields["code"], login["verifier"])
                subject, token_exp, auth_time = verify_identity(token, cfg, review, login["nonce"], clock, fetch_keys)
                # Re-read config after external traffic, before session issuance.
                latest_review = review_configuration(directory)
                latest_cfg = auth_configuration(directory, latest_review)
                latest_publication, _ = configuration(directory)
                if auth_binding(latest_cfg, latest_review, latest_publication) != binding:
                    return fail(start_response)
                session, age = store.issue(subject, login["review_id"], binding, token_exp,
                                           auth_time, expires_at)
                store.revoke(supplied.get(SESSION_COOKIE))
                return redirect(start_response, X_ENROLL if web_enrollment else "/review/" + login["review_id"], [
                    cookie_header(LOGIN_COOKIE, "", 0), cookie_header(SESSION_COOKIE, session, age)])
            is_enroll = path in (X_ENROLL, X_CALLBACK)
            match = PATH.fullmatch(path)
            if is_enroll:
                if (not enrollment.available() or publication["enabled"]
                        or (path == X_ENROLL and (method not in ("GET", "POST") or query != ""))
                        or (path == X_CALLBACK and method != "GET")):
                    return fail(start_response)
                purpose = X_PURPOSE
            else:
                if not match or method not in ("GET", "POST") or query != "":
                    return fail(start_response, "404 Not Found")
                purpose = match[1]
            subject = store.authenticate(supplied.get(SESSION_COOKIE), purpose, binding)
            if subject is not None:
                # Reject stale configuration/session and never trust inherited
                # REMOTE_USER, AUTH_TYPE, Authorization or forwarded-user fields.
                if not hmac.compare_digest(hash_value(subject), review["subject_sha256"]):
                    return fail(start_response)
                if is_enroll:
                    session = supplied[SESSION_COOKIE]
                    browser = browser_binding(session, binding)
                    if path == X_CALLBACK:
                        fields = x_callback_fields(query)
                        result = enrollment.request({"operation": "complete", "browser": browser, **fields})
                        store.revoke(session)
                        if result != {"status": "authorized"}:
                            return fail(start_response)
                        return reply(start_response, "200 OK", document("Compte X autorisé",
                            "<p>L’autorisation média est enregistrée. Aucune publication n’a été envoyée. "
                            "Vous pouvez fermer cette page.</p>"))
                    if method == "GET":
                        csrf = csrf_token(session, binding, review["csrf_key"])
                        return reply(start_response, "200 OK", document("Autoriser X",
                            "<p>Connectez le compte X configuré pour publier des images. "
                            "Cette opération vérifie le compte, mais ne publie rien. "
                            "La publication reste suspendue.</p>"
                            "<form method='post' action='/x/enroll'>"
                            "<input type='hidden' name='csrf' value='" + escape(csrf) + "'>"
                            "<button type='submit' name='confirm' value='yes'>Autoriser X</button></form>"), owner_form=True)
                    if (environ.get("HTTP_ORIGIN") != review["origin"]
                            or environ.get("HTTP_SEC_FETCH_SITE", "same-origin") != "same-origin"
                            or environ.get("CONTENT_TYPE") != "application/x-www-form-urlencoded"):
                        return fail(start_response)
                    length = environ.get("CONTENT_LENGTH", "")
                    if not re.fullmatch(r"[1-9][0-9]{0,2}", length) or int(length) > 256:
                        return fail(start_response)
                    raw = environ["wsgi.input"].read(int(length))
                    if len(raw) != int(length):
                        return fail(start_response)
                    fields = _strict_pairs(parse_qsl(raw.decode("ascii"), strict_parsing=True,
                                                     keep_blank_values=True, max_num_fields=2))
                    if (set(fields) != {"csrf", "confirm"} or fields["confirm"] != "yes"
                            or not hmac.compare_digest(fields["csrf"], csrf_token(session, binding, review["csrf_key"]))):
                        return fail(start_response)
                    result = enrollment.request({"operation": "begin", "browser": browser})
                    if result == {"status": "authorized"}:
                        store.revoke(session)
                        return reply(start_response, "200 OK", document("Compte X déjà autorisé",
                            "<p>Aucune nouvelle demande ni publication n’a été effectuée.</p>"))
                    return redirect(start_response, authorization_url(result, review["origin"]), [])
                verified = dict(environ, REMOTE_USER=subject, AUTH_TYPE="oidc")
                def respond(status, headers, exc_info=None):
                    # On a successfully confirmed POST, retire this session.
                    if method == "POST" and status == "200 OK":
                        store.revoke(supplied.get(SESSION_COOKIE))
                        headers = headers + [cookie_header(SESSION_COOKIE, "", 0)]
                    return start_response(status, headers) if exc_info is None else start_response(status, headers, exc_info)
                return review_app(verified, respond)
            if method != "GET" or path == X_CALLBACK:
                return fail(start_response)
            if not is_enroll:
                pending_review(directory, publication, adapter, review, purpose, clock)
            login_cookie, state, nonce, verifier = store.begin(purpose, binding, supplied.get(LOGIN_COOKIE))
            location = cfg["issuer"] + "authorize?" + urlencode({
                "response_type": "code", "client_id": cfg["client_id"], "scope": "openid",
                "redirect_uri": cfg["redirect_uri"], "state": state, "nonce": nonce,
                "code_challenge": b64url(hashlib.sha256(verifier.encode("ascii")).digest()),
                "code_challenge_method": "S256", "max_age": MAX_AUTH_AGE,
                "response_mode": "query"})
            return redirect(start_response, location, [cookie_header(LOGIN_COOKIE, login_cookie, LOGIN_TTL),
                                                        cookie_header(SESSION_COOKIE, "", 0)])
        except Exception:
            # Raw callbacks, signed tokens, credentials and provider errors
            # must never reach stdout, logs, review HTML or MCP.
            return fail(start_response)
        finally:
            if store is not None:
                store.close()
    return application
