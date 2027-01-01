"""Offline-only OAuth tests; mock all provider I/O."""
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit
from unittest.mock import patch, MagicMock

from social_private import read_private, write_private_json
from social_x_oauth import Config, Session, Store, SCOPES, SKEW, TTL, OAuthBlocked, token_request


def profile(**changes):
    return Config(dict({"version": 1, "client_id": "fictional-client", "client_secret": None,
        "redirect_uri": "http://127.0.0.1:8765/callback", "expected_username": "example"}, **changes))


def response(access="synthetic-access", refresh="synthetic-refresh"):
    return {"token_type": "bearer", "access_token": access, "refresh_token": refresh,
            "scope": " ".join(sorted(SCOPES)), "expires_in": 7200}


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.s = Session(profile(), lambda: self.now)

    def test_s256_exact_scope_and_random_state(self):
        parsed = urlsplit(self.s.url())
        self.assertEqual((parsed.scheme, parsed.netloc, parsed.path), ("https", "x.com", "/i/oauth2/authorize"))
        query = parse_qs(parsed.query)
        self.assertEqual(set(query["scope"][0].split()), SCOPES)
        self.assertEqual(query["code_challenge_method"], ["S256"])
        challenge = base64.urlsafe_b64encode(hashlib.sha256(self.s.verifier.encode()).digest()).rstrip(b"=").decode()
        self.assertEqual(query["code_challenge"], [challenge])
        self.assertNotEqual(self.s.state, Session(profile()).state)
        self.assertNotIn(self.s.verifier, self.s.url())

    def test_success_only_once(self):
        target = "/callback?" + urlencode({"state": self.s.state, "code": "fictional-code"})
        result = self.s.consume(target)
        self.assertEqual(result["code"], "fictional-code")
        self.assertEqual(result["code_verifier"], self.s.verifier)
        with self.assertRaises(OAuthBlocked):
            self.s.consume(target)

    def test_wrong_state_and_duplicate_parameters(self):
        for target in ("/callback?state=wrong&code=test",
            "/callback?state="+self.s.state+"&state=wrong&code=test",
            "/other?state="+self.s.state+"&code=test"):
            with self.assertRaises(OAuthBlocked):
                self.s.consume(target)
        self.assertFalse(self.s.used)

    def test_expired(self):
        self.now += TTL+1
        with self.assertRaises(OAuthBlocked):
            self.s.consume("/callback?state="+self.s.state+"&code=test")

    def test_declined_is_consumed(self):
        with self.assertRaises(OAuthBlocked):
            self.s.consume("/callback?state="+self.s.state+"&error=access_denied")
        self.assertTrue(self.s.used)

    def test_callback_restricted(self):
        for uri in ("https://example.com/callback", "http://localhost:8765/callback",
                    "http://127.0.0.1:80/callback", "http://127.0.0.1:8765/callback?test=1"):
            with self.assertRaises(OAuthBlocked):
                profile(redirect_uri=uri)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)
        self.now = 100000
        self.requests = []
        self.account = {"id": "456", "username": "Example"}
        self.failure = None
        self.first = response()
        self.next = response("next-access", "next-refresh")
        self.store = Store(self.path, profile(), lambda: self.now, self.exchange, self.identity)

    def tearDown(self):
        self.temp.cleanup()

    def exchange(self, config, form):
        self.requests.append(form["grant_type"])
        if self.failure:
            raise self.failure
        return self.first if form["grant_type"] == "authorization_code" else self.next

    def identity(self, method, path, token):
        self.assertEqual((method, path), ("GET", "/2/users/me"))
        return {"data": self.account}

    def enroll(self, **kw):
        return self.store.enroll({"grant_type": "authorization_code"}, **kw)

    def record(self):
        return json.loads(read_private(self.store.path, 32768))

    def test_enroll_and_reuse(self):
        result = self.enroll()
        self.assertEqual(result, {"status": "authorized", "user_id": "456", "username": "Example"})
        self.assertEqual(self.store.token_for("456"), "synthetic-access")
        self.assertEqual(self.requests, ["authorization_code"])
        self.assertEqual(self.store.path.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("synthetic-access", json.dumps(result))

    def test_wrong_user(self):
        self.account["username"] = "other"
        with self.assertRaises(OAuthBlocked):
            self.enroll()
        self.assertFalse(self.store.path.exists())

    def test_wrong_id_and_client(self):
        self.enroll()
        with self.assertRaises(OAuthBlocked):
            self.store.token_for("999")
        other = Store(self.path, profile(client_id="another-client"), lambda: self.now,
                      self.exchange, self.identity)
        with self.assertRaises(OAuthBlocked):
            other.token_for("456")
        with self.assertRaises(OAuthBlocked):
            other.enroll({"grant_type": "authorization_code"}, replace=True)
        self.assertEqual(self.requests, ["authorization_code"])

    def test_exact_scope_required(self):
        for scope in ("tweet.read", " ".join(sorted(SCOPES | {"dm.read"}))):
            self.first["scope"] = scope
            with self.assertRaises(OAuthBlocked):
                self.enroll()
        self.assertFalse(self.store.path.exists())

    def test_refresh_rotates_and_persists(self):
        self.enroll()
        self.now += 7200 - SKEW
        self.assertEqual(self.store.token_for("456"), "next-access")
        self.assertEqual(self.record()["refresh_token"], "next-refresh")
        self.assertEqual(self.store.token_for("456"), "next-access")
        self.assertEqual(self.requests, ["authorization_code", "refresh_token"])

    def test_missing_refresh_scope_inherits_previous_grant(self):
        self.enroll()
        self.next.pop("scope")
        self.now += 7200
        self.assertEqual(self.store.token_for("456"), "next-access")

    def test_uncertain_refresh_fails_closed(self):
        self.enroll()
        self.now += 7200
        self.failure = TimeoutError("secret response")
        with self.assertRaises(OAuthBlocked) as cm:
            self.store.token_for("456")
        self.assertNotIn("secret", str(cm.exception))
        self.assertEqual(self.record()["state"], "refreshing")
        self.assertNotIn("refresh_token", self.record())
        self.failure = None
        with self.assertRaises(OAuthBlocked):
            self.store.token_for("456")
        self.assertEqual(self.requests, ["authorization_code", "refresh_token"])
        self.enroll(replace=True)
        self.assertEqual(self.record()["state"], "ready")

    def test_bad_refresh_response_not_retried(self):
        self.enroll()
        self.now += 7200
        self.next.pop("refresh_token")
        with self.assertRaises(OAuthBlocked):
            self.store.token_for("456")
        self.assertEqual(self.record()["state"], "refreshing")

    def test_no_implicit_replacement(self):
        self.enroll()
        with self.assertRaises(OAuthBlocked):
            self.enroll()
        self.assertEqual(self.requests, ["authorization_code"])

    def test_lock_contention(self):
        with self.store.lock():
            with self.assertRaises(BlockingIOError):
                self.enroll()
        self.assertEqual(self.requests, [])

    def test_unsafe_token_file(self):
        self.enroll()
        self.store.path.chmod(0o644)
        with self.assertRaises(PermissionError):
            self.store.token_for("456")

    def test_no_follow_private_file(self):
        target = self.path / "target"
        target.write_text("test")
        target.chmod(0o600)
        link = self.path / "link"
        link.symlink_to(target)
        with self.assertRaises(PermissionError):
            read_private(link)
        with self.assertRaises(PermissionError):
            write_private_json(link, {"synthetic": True})


class TransportTests(unittest.TestCase):
    @patch("social_x_oauth.build_opener")
    def test_public_and_confidential_fixed_token_endpoint(self, opener):
        fake = MagicMock()
        fake.status = 200
        fake.read.return_value = json.dumps(response()).encode()
        opener.return_value.open.return_value.__enter__.return_value = fake
        for secret in (None, "fictional-secret"):
            cfg = profile(client_secret=secret)
            token_request(cfg, {"grant_type": "refresh_token", "refresh_token": "fictional-refresh"})
            request = opener.return_value.open.call_args.args[0]
            self.assertEqual(request.full_url, "https://api.x.com/2/oauth2/token")
            self.assertEqual(request.get_method(), "POST")
            self.assertEqual(parse_qs(request.data.decode())["client_id"], ["fictional-client"])
            self.assertEqual(request.has_header("Authorization"), secret is not None)

    @patch("social_x_oauth.build_opener")
    def test_unrelated_form_is_refused_without_network(self, opener):
        with self.assertRaises(OAuthBlocked):
            token_request(profile(), {"grant_type": "password"})
        opener.assert_not_called()


class MediaGrantTests(unittest.TestCase):
    def test_separate_scope_and_store_preserves_text_credentials(self):
        value = {'version':2,'client_id':'fictional-client','client_secret':None,
                 'redirect_uri':'http://127.0.0.1:8765/callback','expected_username':'example','media_scope':'media.write'}
        config = Config(value, media=True)
        self.assertEqual(config.scopes, SCOPES | {'media.write'})
        with self.assertRaises(OAuthBlocked):
            Config(value)
        with self.assertRaises(OAuthBlocked):
            Config(dict(value,media_scope='dm.write'),media=True)
        scope = ' '.join(sorted(config.scopes))
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)
            text_store=Store(path,profile(),lambda:100000,lambda c,f:response(),
                             lambda *args:{'data':{'id':'456','username':'example'}})
            text_store.enroll({'grant_type':'authorization_code'})
            original=text_store.path.read_bytes()
            media_store=Store(path,config,lambda:100000,lambda c,f:dict(response('media-token'),scope=scope),
                              lambda *args:{'data':{'id':'456','username':'example'}})
            media_store.enroll({'grant_type':'authorization_code'})
            self.assertNotEqual(text_store.path,media_store.path)
            self.assertEqual(text_store.path.read_bytes(),original)
            self.assertEqual(media_store.token_for('456'),'media-token')
            self.assertEqual(text_store.token_for('456'),'synthetic-access')
            with self.assertRaises(OAuthBlocked):
                media_store.token_for('999')


if __name__ == "__main__":
    unittest.main(verbosity=2)

