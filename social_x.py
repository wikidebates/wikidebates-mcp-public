"""First social adapter: X API v2 original text posts (OAuth user context).

No media, replies, DMs, OAuth enrollment or browser automation in this stage.
Only the fixed official API origin is accepted. No automatic retries.
"""
import json
import http.client
import os
from pathlib import Path
import socket
import ssl
import stat
import struct
import re
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from social_publication import Rejected, Uncertain, SLUG, _check

REMOTE_ID = re.compile(r"[0-9]{1,19}\Z")

API = "https://api.x.com"
MAX_RESPONSE = 65536


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


# Fixed host-side Unix socket, provisioned only via a reviewed operator unit.
# The worker keeps AF_UNIX-only networking and verifies end-to-end TLS itself.
X_RELAY = Path("/run/wikidebates-social-x-egress/connect.sock")
X_RELAY_REQUESTS = frozenset({("GET", API + "/2/users/me"),
    ("POST", API + "/2/tweets"), ("POST", API + "/2/media/upload"),
    ("POST", API + "/2/media/metadata"), ("POST", API + "/2/oauth2/token")})


def checked_relay_path():
    for component in X_RELAY.parents:
        mode = component.lstat()
        if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != 0 or mode.st_mode & 0o022:
            raise PermissionError("untrusted X relay directory")
    entry = X_RELAY.lstat()
    if (not stat.S_ISSOCK(entry.st_mode) or entry.st_uid != 0
            or entry.st_gid != os.getgid() or stat.S_IMODE(entry.st_mode) != 0o660):
        raise PermissionError("untrusted X relay socket")
    return str(X_RELAY)


class XRelayConnection(http.client.HTTPSConnection):
    def connect(self):
        if (self.host != "api.x.com" or self.port != 443 or self._tunnel_host
                or self.source_address is not None
                or self._context.verify_mode != ssl.CERT_REQUIRED or not self._context.check_hostname):
            raise PermissionError("X relay requires exact verified TLS origin")
        path = checked_relay_path()
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            upstream.settimeout(self.timeout)
            upstream.connect(path)
            _, uid, _ = struct.unpack("3i", upstream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != 0:
                raise PermissionError("untrusted X relay peer")
            self.sock = self._context.wrap_socket(upstream, server_hostname="api.x.com")
        except BaseException:
            upstream.close()
            raise


class XRelayHandler(HTTPSHandler):
    def https_open(self, request):
        if (request.get_method(), request.full_url) not in X_RELAY_REQUESTS:
            raise PermissionError("unsupported X relay operation")
        return self.do_open(XRelayConnection, request, context=self._context)


def x_opener_handlers():
    # No ambient HTTP proxy, redirects, dynamic relay paths or fallback on relay failure.
    mode = os.environ.get("WIKIDEBATES_X_RELAY")
    if mode is None:
        return ProxyHandler({}), NoRedirect()
    if mode != "1":
        raise ValueError("unsupported X relay mode")
    return ProxyHandler({}), NoRedirect(), XRelayHandler(context=ssl.create_default_context())


def transport(method, path, token, body=None):
    return _transport(method, path, token, body, image=False)


def image_transport(method, path, token, body=None):
    return _transport(method, path, token, body, image=True)


def _transport(method, path, token, body=None, *, image):
    allowed = {("GET", "/2/users/me"), ("POST", "/2/tweets")}
    if image:
        allowed |= {("POST", "/2/media/upload"), ("POST", "/2/media/metadata")}
    if (method, path) not in allowed:
        raise ValueError("unsupported X operation")
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9._~+/%=\-]{1,4096}", token):
        raise Rejected("invalid token")
    payload = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
    if payload is not None and len(payload) > (6_700_000 if image and path == "/2/media/upload" else 8192):
        raise Rejected("request body too large")
    request = Request(API + path, method=method, data=payload, headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/json",
        "Content-Type": "application/json",
    })
    try:
        with build_opener(*x_opener_handlers()).open(request, timeout=15) as result:
            status = result.status
            raw = result.read(MAX_RESPONSE + 1)
    except HTTPError as exc:
        # Never retain provider response text, which may contain private data.
        status = exc.code
        exc.close()
        if status in {400, 401, 403, 404, 422, 429}:
            raise Rejected("provider rejected request") from None
        raise Uncertain("unexpected provider status") from None
    except (URLError, TimeoutError, OSError):
        raise Uncertain("provider unavailable") from None
    if len(raw) > MAX_RESPONSE or status not in {200, 201}:
        raise Uncertain("invalid provider response")
    try:
        result = json.loads(raw)
    except (ValueError, UnicodeError):
        raise Uncertain("invalid provider response") from None
    if not isinstance(result, dict):
        raise Uncertain("invalid provider response")
    return result


class XAdapter:
    platform = "x"

    def __init__(self, account, expected_user_id, token_source, request=transport, *, image_profile=None,
                 image_token_source=None, image_request=image_transport, clock=lambda: int(time.time()), monotonic=time.monotonic):
        _check(account, SLUG, "account alias")
        _check(expected_user_id, REMOTE_ID, "X user id")
        self.account = account
        self.identity = self.expected_user_id = expected_user_id
        self.token_source = token_source
        self.request = request
        self.image_profile = image_profile
        self.image_token_source = image_token_source
        self.image_request = image_request
        self.clock = clock
        self.monotonic = monotonic

    @property
    def image_reserve(self):
        return self.image_profile['reserve_microusd'] if self.image_profile else None

    @property
    def image_valid_until(self):
        return self.image_profile['cost_reviewed_until'] if self.image_profile else None

    def image_draft_allowed(self, now):
        return (self.image_profile is not None and type(self.image_reserve) is int
                and 210000 <= self.image_reserve <= 10**9
                and type(self.image_valid_until) is int and now < self.image_valid_until <= now + 31 * 86400)

    def image_publish_allowed(self, now):
        return (self.image_draft_allowed(now) and self.image_profile['enabled'] is True
                and self.image_token_source is not None)

    def validate(self, text):
        if not isinstance(text, str) or not text.strip():
            raise ValueError("empty publication")
        if any(ord(c) < 32 and c not in "\n\t" for c in text):
            raise ValueError("invalid publication character")
        # Intentionally conservative, not the complete X weighted-text parser.
        # X remains authoritative for graphemes, shortened URLs and other cases.
        if len(text.encode("utf-8")) > 2048 or sum(1 if ord(c) <= 0x10FF else 2 for c in text) > 280:
            raise ValueError("publication exceeds initial text limit")

    def publish(self, text):
        self.validate(text)
        try:
            token = self.token_source()
            result = self.request("GET", "/2/users/me", token)
            if result.get("data", {}).get("id") != self.expected_user_id:
                raise Rejected("account mismatch")
        except Exception:
            # No post request has been attempted. Never write on another account.
            raise Rejected("identity preflight failed") from None
        result = self.request("POST", "/2/tweets", token, {"text": text})
        if result.get("errors"):
            raise Uncertain("ambiguous response")
        data = result.get("data")
        remote = data.get("id") if isinstance(data, dict) else None
        if not isinstance(remote, str) or not REMOTE_ID.fullmatch(remote):
            raise Uncertain("missing provider receipt")
        return remote


    def publish_image(self, text, blob, manifest, alt, ai, reserve):
        """One fixed image attempt, called only after independent review and claim.

        Fail closed prior to the post if identity, upload or metadata fails;
        any ambiguous external step retains the queue reservation, with no retry.
        """
        from social_image import prepare_x_upload, parse_x_upload, prepare_x_post, prepare_x_metadata, validate_alt
        self.validate(text)
        validate_alt(alt)
        if (type(ai) is not bool or not self.image_publish_allowed(self.clock()) or reserve != self.image_reserve):
            raise Rejected("image publication not authorized")
        payload = prepare_x_upload(blob, manifest)
        try:
            token = self.image_token_source()
            identity = self.image_request("GET", "/2/users/me", token)
            if identity.get("errors") or identity.get("data", {}).get("id") != self.expected_user_id:
                raise Rejected("account mismatch")
        except Exception:
            raise Rejected("identity preflight failed") from None
        if not self.image_publish_allowed(self.clock()):
            raise Rejected("image cost review expired")
        started = self.monotonic()
        upload = self.image_request("POST", "/2/media/upload", token, payload)
        try:
            media_id, ttl = parse_x_upload(upload)
        except ValueError:
            raise Uncertain("ambiguous media receipt") from None
        def still_ready():
            return self.monotonic() < started + ttl and self.image_publish_allowed(self.clock())
        if not still_ready():
            raise Rejected("image expired before metadata")
        metadata = self.image_request("POST", "/2/media/metadata", token, prepare_x_metadata(media_id, alt))
        if (not isinstance(metadata, dict) or metadata.get("errors")
                or not isinstance(metadata.get("data"), dict) or metadata["data"].get("id") != media_id):
            raise Uncertain("ambiguous metadata receipt")
        if not still_ready():
            raise Rejected("image expired before post")
        result = self.image_request("POST", "/2/tweets", token,
                                    prepare_x_post(text, media_id) | {"made_with_ai": ai})
        if not isinstance(result, dict) or result.get("errors"):
            raise Uncertain("ambiguous response")
        data = result.get("data")
        remote = data.get("id") if isinstance(data, dict) else None
        if not isinstance(remote, str) or not REMOTE_ID.fullmatch(remote):
            raise Uncertain("missing provider receipt")
        return remote
