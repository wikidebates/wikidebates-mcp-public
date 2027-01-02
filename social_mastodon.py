"""Portable candidate: original public text posts through Mastodon's REST API.

The instance hostname and immutable account ID must come from an independently
reviewed, private operator profile. Never accept them from an MCP request.
This module is not wired into the gateway, review portal, or worker.
"""
import json
import re
import unicodedata
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from social_publication import Rejected, Uncertain, SLUG, REMOTE_ID, _check

ACCOUNT_ID = re.compile(r"[0-9]{1,24}\Z")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
TOKEN = re.compile(r"[A-Za-z0-9._~+/%=\-]{1,4096}\Z")
VERIFY = "/api/v1/accounts/verify_credentials"
POST = "/api/v1/statuses"
MAX_RESPONSE = 131072


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def hostname(value):
    # No URL, port, userinfo, IP literal, path or trailing dot. This does
    # not replace the operator's DNS/egress review of the configured host.
    if not isinstance(value, str) or not 1 <= len(value) <= 100:
        raise ValueError("invalid instance")
    labels = value.split(".")
    if len(labels) < 2 or not all(LABEL.fullmatch(x) for x in labels) or not labels[-1][0].isalpha():
        raise ValueError("invalid instance")
    return value


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def transport(host, method, path, token, body=None):
    if (method, path) not in {("GET", VERIFY), ("POST", POST)}:
        raise ValueError("unsupported operation")
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise Rejected("invalid token")
    origin = "https://" + hostname(host)
    data = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
    request = Request(origin + path, method=method, data=data, headers={
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json",
        "Accept": "application/json",
    })
    try:
        # No redirect, inherited proxy environment, or automatic HTTP retry.
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=15) as result:
            status = result.status
            raw = result.read(MAX_RESPONSE + 1)
    except HTTPError as exc:
        status = exc.code
        exc.close()
        if status in {400, 401, 403, 404, 422, 429}:
            raise Rejected("provider rejected request") from None
        raise Uncertain("unexpected provider status") from None
    except (URLError, TimeoutError, OSError):
        raise Uncertain("provider unavailable") from None
    if status not in {200, 201} or len(raw) > MAX_RESPONSE:
        raise Uncertain("invalid provider response")
    try:
        value = json.loads(raw, object_pairs_hook=unique_pairs)
    except (ValueError, UnicodeError):
        raise Uncertain("invalid provider response") from None
    if not isinstance(value, dict):
        raise Uncertain("invalid provider response")
    return value


class MastodonAdapter:
    platform = "mastodon"

    def __init__(self, account, instance, account_id, token_source, request=transport):
        _check(account, SLUG, "account alias")
        _check(account_id, ACCOUNT_ID, "Mastodon account ID")
        self.account = account
        self.instance = hostname(instance)
        self.account_id = account_id
        self.identity = self.instance + ":" + account_id
        _check(self.identity, REMOTE_ID, "account identity")
        self.token_source = token_source
        self.request = request

    def validate(self, text):
        if not isinstance(text, str) or not text.strip():
            raise ValueError("empty publication")
        if any(unicodedata.category(c) in {"Cc", "Cs"} and c not in "\n\t" for c in text):
            raise ValueError("invalid publication character")
        # Conservative initial cap; the instance remains authoritative.
        if len(text) > 500 or len(text.encode("utf-8")) > 2048:
            raise ValueError("publication exceeds initial text limit")

    def publish(self, text):
        self.validate(text)
        try:
            token = self.token_source()
            if not isinstance(token, str) or not TOKEN.fullmatch(token):
                raise ValueError("invalid token")
            account = self.request(self.instance, "GET", VERIFY, token)
            if (not isinstance(account, dict) or account.get("id") != self.account_id
                    or "error" in account):
                raise ValueError("account mismatch")
        except Exception:
            # No POST has occurred, including on an uncertain GET.
            raise Rejected("identity preflight failed") from None
        result = self.request(self.instance, "POST", POST, token, {
            "status": text,
            "visibility": "public",
        })
        if not isinstance(result, dict):
            raise Uncertain("invalid provider receipt")
        remote = result.get("id")
        author = result.get("account")
        if (not isinstance(remote, str) or not ACCOUNT_ID.fullmatch(remote)
                or not isinstance(author, dict) or author.get("id") != self.account_id
                or result.get("visibility") != "public" or "error" in result):
            raise Uncertain("ambiguous provider receipt")
        return remote
