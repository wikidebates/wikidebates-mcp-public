"""First social adapter: X API v2 original text posts (OAuth user context).

No media, replies, DMs, OAuth enrollment or browser automation in this stage.
Only the fixed official API origin is accepted. No automatic retries.
"""
import json
import re
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from social_publication import Rejected, Uncertain, SLUG, _check

REMOTE_ID = re.compile(r"[0-9]{1,19}\Z")

API = "https://api.x.com"
MAX_RESPONSE = 65536


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def transport(method, path, token, body=None):
    if (method, path) not in {("GET", "/2/users/me"), ("POST", "/2/tweets")}:
        raise ValueError("unsupported X operation")
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9._~+/%=\-]{1,4096}", token):
        raise Rejected("invalid token")
    payload = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
    request = Request(API + path, method=method, data=payload, headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/json",
        "Content-Type": "application/json",
    })
    try:
        with build_opener(NoRedirect()).open(request, timeout=15) as result:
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

    def __init__(self, account, expected_user_id, token_source, request=transport):
        _check(account, SLUG, "account alias")
        _check(expected_user_id, REMOTE_ID, "X user id")
        self.account = account
        self.identity = self.expected_user_id = expected_user_id
        self.token_source = token_source
        self.request = request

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
