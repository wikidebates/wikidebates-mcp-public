"""Offline-only signed ID tokens, independent browser sessions, and review integration."""
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re
import secrets
import tempfile
import time
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

from social_gateway import dispatch
from social_private import write_private_json
from social_review_oidc import (LOGIN_COOKIE, SESSION_COOKIE, auth_configuration,
                                b64url, create_authenticated_app, exchange_code, jwks,
                                verify_identity)

OWNER = "a" * 64
SUBJECT = "oidc|synthetic-owner"
REVIEW = "3" * 32
ID = "1" * 32
REVIEW2 = "4" * 32
ID2 = "2" * 32
ORIGIN = "https://review.example.org"


class OidcTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(cls.key.public_key()))
        cls.jwk.update(kid="synthetic-key", alg="RS256", use="sig")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)
        self.now = int(time.time())
        self.publication = {"version": 1, "owner": OWNER, "account": "example", "x_user_id": "123",
                    "enabled": False, "monthly_cap_microusd": 0, "reserve_per_attempt_microusd": 210000}
        self.review = {"version": 1, "enabled": True, "origin": ORIGIN, "timezone": "Europe/Paris",
                       "csrf_key": secrets.token_hex(32),
                       "subject_sha256": hashlib.sha256(SUBJECT.encode()).hexdigest()}
        self.oidc = {"version": 1, "enabled": True, "issuer": "https://example.auth0.com/",
                     "client_id": "review-client", "mcp_client_id": "mcp-client",
                     "client_secret": secrets.token_urlsafe(32)}
        self.write_profiles()
        for draft, review in ((ID, REVIEW), (ID2, REVIEW2)):
            self.assertEqual(self.call("draft", {"id": draft, "platform": "x", "account": "example",
              "body": "Texte synthétique", "due_at": self.now+600})["status"], "ok")
            self.assertEqual(self.call("request_review", {"id": review, "ids": [draft]})["status"], "ok")
        # Campaign creation uses the actual wall clock, so capture the test
        # clock afterwards; a second boundary must not make a new review stale.
        self.now = int(time.time())
        self.network = []
        self.nonce = None
        self.verifier_challenge = None
        self.claim_overrides = {}
        self.signing_key = self.key
        self.keys = {"keys": [self.jwk]}
        self.app = create_authenticated_app(self.path, clock=lambda: self.now,
                                            exchange=self.exchange, fetch_keys=self.fetch_keys)

    def tearDown(self):
        self.temp.cleanup()

    def write_profiles(self):
        write_private_json(self.path / "social.local.json", self.publication)
        write_private_json(self.path / "social-review.local.json", self.review)
        write_private_json(self.path / "social-review-oidc.local.json", self.oidc)

    def call(self, operation, parameters):
        return dispatch(self.path, {"version": 1, "operation": operation, "owner": OWNER, "parameters": parameters})

    def token(self, **overrides):
        claims = {"iss": self.oidc["issuer"], "aud": self.oidc["client_id"], "sub": SUBJECT,
                  "exp": int(time.time())+600, "iat": int(time.time()), "auth_time": int(time.time()),
                  "nonce": self.nonce}
        claims.update(overrides)
        return jwt.encode(claims, self.signing_key, algorithm="RS256", headers={"kid": "synthetic-key"})

    def exchange(self, cfg, code, verifier):
        self.network.append("exchange")
        self.assertEqual(code, "synthetic-code")
        self.assertEqual(cfg["redirect_uri"], ORIGIN+"/auth/callback")
        self.assertEqual(b64url(hashlib.sha256(verifier.encode()).digest()), self.verifier_challenge)
        return self.token(**self.claim_overrides)

    def fetch_keys(self, cfg):
        self.network.append("jwks")
        return self.keys

    def http(self, path="/review/"+REVIEW, method="GET", cookie="", fields=None, **changes):
        status = {}
        raw = urlencode(fields).encode("ascii") if fields is not None else b""
        environ = {"wsgi.url_scheme": "https", "HTTP_HOST": "review.example.org",
                   "SCRIPT_NAME": "", "QUERY_STRING": "", "HTTP_COOKIE": cookie,
                   "PATH_INFO": path, "REQUEST_METHOD": method, "HTTP_ORIGIN": ORIGIN,
                   "HTTP_SEC_FETCH_SITE": "same-origin", "CONTENT_TYPE": "application/x-www-form-urlencoded",
                   "CONTENT_LENGTH": str(len(raw)), "wsgi.input": BytesIO(raw)}
        environ.update(changes)
        def start_response(code, headers):
            status.update(code=code, headers=headers)
        body = b"".join(self.app(environ, start_response)).decode()
        return status["code"], status["headers"], body

    def find_cookie(self, headers, name):
        return next(v.split(";",1)[0] for k,v in headers if k=="Set-Cookie" and v.startswith(name+"="))

    def login(self, review=REVIEW):
        code, headers, body = self.http("/review/"+review)
        self.assertEqual(code, "303 See Other")
        self.assertNotIn("Texte synthétique", body)
        parsed = urlsplit(dict(headers)["Location"])
        self.assertEqual(parsed.scheme + "://" + parsed.netloc + parsed.path,
                         self.oidc["issuer"] + "authorize")
        items = {k:v[0] for k,v in parse_qs(parsed.query).items()}
        self.assertEqual(items["scope"], "openid")
        self.assertEqual(items["max_age"], "600")
        self.assertEqual(items["code_challenge_method"], "S256")
        self.assertNotIn("client_secret", items)
        self.assertNotIn("audience", items)
        self.nonce = items["nonce"]
        self.verifier_challenge = items["code_challenge"]
        return self.find_cookie(headers, LOGIN_COOKIE), items["state"]

    def callback(self, cookie, state, **more):
        params = {"state": state, "code": "synthetic-code"} | more
        return self.http("/auth/callback", cookie=cookie, QUERY_STRING=urlencode(params))

    def session(self):
        cookie, state = self.login()
        code, headers, body = self.callback(cookie, state)
        self.assertEqual(code, "303 See Other")
        self.assertEqual(dict(headers)["Location"], "/review/"+REVIEW)
        self.assertNotIn("synthetic-code", body)
        return self.find_cookie(headers, SESSION_COOKIE), cookie, state

    def state(self):
        return self.call("status", {"id": ID})["item"]["state"]

    def test_signed_login_review_and_confirmation(self):
        session, cookie, state = self.session()
        code, headers, body = self.http(cookie=session)
        self.assertEqual(code, "200 OK")
        self.assertIn("Texte synthétique", body)
        self.assertEqual(self.state(), "draft")
        form = {"digest": re.search(r"name='digest' value='([a-f0-9]+)'", body)[1],
                "csrf": re.search(r"name='csrf' value='([a-f0-9]+)'", body)[1], "confirm": "yes"}
        code, headers, body = self.http(method="POST", cookie=session, fields=form)
        self.assertEqual(code, "200 OK")
        self.assertIn("Campagne autorisée", body)
        self.assertEqual(self.state(), "approved")
        self.assertEqual(self.find_cookie(headers, SESSION_COOKIE), SESSION_COOKIE+"=")
        self.assertEqual(self.http(method="POST", cookie=session, fields=form)[0], "403 Forbidden")
        self.assertEqual(self.callback(cookie, state)[0], "403 Forbidden")
        self.assertEqual(self.network, ["exchange", "jwks"])

    def test_untrusted_bearer_and_remote_user_never_bypass_login(self):
        code, headers, body = self.http(REMOTE_USER=SUBJECT, AUTH_TYPE="oidc",
                                        HTTP_AUTHORIZATION="Bearer forged", HTTP_X_FORWARDED_USER=SUBJECT)
        self.assertEqual(code, "303 See Other")
        self.assertNotIn("Texte synthétique", body)
        self.assertEqual(self.http(method="POST", REMOTE_USER=SUBJECT, AUTH_TYPE="oidc")[0], "403 Forbidden")
        self.assertEqual(self.network, [])
        self.assertEqual(self.state(), "draft")

    def test_state_and_browser_binding_required_before_exchange(self):
        cookie, state = self.login()
        self.assertEqual(self.callback("", state)[0], "403 Forbidden")
        self.assertEqual(self.callback(cookie, secrets.token_urlsafe(32))[0], "403 Forbidden")
        self.assertEqual(self.network, [])
        self.assertEqual(self.callback(cookie, state)[0], "303 See Other")
        self.assertEqual(self.callback(cookie, state)[0], "403 Forbidden")
        self.assertEqual(self.network, ["exchange", "jwks"])

    def test_expired_login(self):
        cookie, state = self.login()
        self.now += 301
        self.assertEqual(self.callback(cookie, state)[0], "403 Forbidden")
        self.assertEqual(self.network, [])

    def test_wrong_issuer_in_callback(self):
        cookie, state = self.login()
        self.assertEqual(self.callback(cookie, state, iss="https://evil.auth0.com/")[0], "403 Forbidden")
        self.assertEqual(self.network, [])

    def test_error_callback_is_consumed_without_exchange(self):
        cookie, state = self.login()
        self.assertEqual(self.http("/auth/callback", cookie=cookie, QUERY_STRING=urlencode({
            "state": state, "error": "access_denied", "error_description": "synthetic"}))[0], "403 Forbidden")
        self.assertEqual(self.callback(cookie, state)[0], "403 Forbidden")
        self.assertEqual(self.network, [])

    def test_invalid_claims_and_signature(self):
        for overrides in ({"sub": "other-owner"}, {"aud": "mcp-client"}, {"iss": "https://evil.auth0.com/"},
                          {"nonce": "wrong"}, {"auth_time": int(time.time())-601},
                          {"exp": int(time.time())-1}, {"iat": int(time.time())-301},
                          {"azp": "mcp-client"}, {"aud": ["review-client", "mcp-client"]}):
            cookie, state = self.login()
            self.claim_overrides = overrides
            self.assertEqual(self.callback(cookie, state)[0], "403 Forbidden", overrides)
            self.assertEqual(self.state(), "draft")
        self.claim_overrides = {}
        self.signing_key = self.other_key
        cookie, state = self.login()
        self.assertEqual(self.callback(cookie, state)[0], "403 Forbidden")

    def test_wrong_alg_and_duplicate_key_fail_closed(self):
        cookie, state = self.login()
        cfg = auth_configuration(self.path, self.review)
        bad = jwt.encode({"sub": SUBJECT}, secrets.token_bytes(32), algorithm="HS256", headers={"kid":"synthetic-key"})
        with self.assertRaises(ValueError):
            verify_identity(bad, cfg, self.review, self.nonce, lambda: self.now, self.fetch_keys)
        self.assertEqual(self.network, [])
        self.keys = {"keys": [self.jwk, self.jwk]}
        self.assertEqual(self.callback(cookie, state)[0], "403 Forbidden")

    def test_session_bound_to_exact_review_and_profile(self):
        session, _, _ = self.session()
        self.assertEqual(self.http("/review/"+REVIEW2, cookie=session)[0], "303 See Other")
        self.assertEqual(self.http("/review/"+REVIEW2, method="POST", cookie=session)[0], "403 Forbidden")
        self.publication["monthly_cap_microusd"] = 1000000
        self.write_profiles()
        self.assertEqual(self.http(cookie=session, method="POST")[0], "403 Forbidden")
        self.assertEqual(self.state(), "draft")

    def test_session_age_and_cookie_security(self):
        session, _, _ = self.session()
        self.now += 601
        self.assertEqual(self.http(cookie=session, method="POST")[0], "403 Forbidden")
        self.now -= 601
        code, headers, _ = self.http("/review/"+REVIEW2)
        self.assertEqual(code, "303 See Other")
        values = [v for k,v in headers if k=="Set-Cookie"]
        self.assertTrue(all("Secure; HttpOnly; SameSite=Lax" in v and "Path=/" in v for v in values))
        self.assertTrue(all("Domain=" not in v for v in values))
        self.assertEqual(self.http(cookie=session+"; "+session)[0], "403 Forbidden")
        self.assertEqual(self.http(cookie=session, HTTP_HOST="evil.example.org")[0], "403 Forbidden")
        self.assertEqual(self.http(cookie=session, **{"wsgi.url_scheme":"http"})[0], "403 Forbidden")

    def test_disabled_or_same_client_refused(self):
        self.oidc["enabled"] = False
        self.write_profiles()
        self.assertEqual(self.http()[0], "403 Forbidden")
        self.oidc["enabled"] = True
        self.oidc["client_id"] = self.oidc["mcp_client_id"]
        self.write_profiles()
        self.assertEqual(self.http()[0], "403 Forbidden")
        self.assertEqual(self.network, [])

    def test_fixed_token_and_jwks_endpoints(self):
        cfg = auth_configuration(self.path, self.review)
        with patch("social_review_oidc.fetch_json", return_value={"id_token":"synthetic"}) as fetch:
            self.assertEqual(exchange_code(cfg, "synthetic-code", "verifier"), "synthetic")
            request = fetch.call_args[0][0]
            self.assertEqual(request.full_url, cfg["issuer"]+"oauth/token")
            self.assertEqual(request.method, "POST")
            self.assertTrue(request.get_header("Authorization").startswith("Basic "))
            self.assertNotIn("client_secret", request.data.decode())
            self.assertEqual(jwks(cfg), {"id_token":"synthetic"})
            request = fetch.call_args[0][0]
            self.assertEqual(request.full_url, cfg["issuer"]+".well-known/jwks.json")
            self.assertIsNone(request.get_header("Authorization"))

    def test_readonly_preflight_reports_only_bounded_status(self):
        from social_review_preflight import inspect
        before = set(self.path.iterdir())
        with patch("social_review_preflight.version", side_effect=lambda n: {
                "PyJWT": "2.15.0", "cryptography": "51.0.1", "cffi": "2.1.1",
                "pycparser": "3.0", "gunicorn": "27.0.1"}[n]):
            result = inspect(self.path)
        self.assertEqual(result["status"], "local_profiles_ready_for_paused_test")
        self.assertFalse(result["live_identity_verified"])
        self.assertFalse(result["proxy_tls_verified"])
        self.assertTrue(result["reference_dependency_versions"])
        with patch("social_review_preflight.version", return_value="1.0"):
            self.assertEqual(inspect(self.path)["status"], "blocked")
        self.assertEqual(set(self.path.iterdir()), before)
        self.assertFalse((self.path / "review-auth.sqlite3").exists())
        self.assertNotIn(self.oidc["client_secret"], json.dumps(result))
        self.publication["enabled"] = True
        self.write_profiles()
        with patch("social_review_preflight.version", side_effect=lambda n: {
                "PyJWT": "2.15.0", "cryptography": "51.0.1", "cffi": "2.1.1",
                "pycparser": "3.0", "gunicorn": "27.0.1"}[n]):
            self.assertEqual(inspect(self.path)["status"], "blocked")

    def test_private_store_contains_no_raw_browser_cookie_or_tokens(self):
        session, cookie, state = self.session()
        auth = self.path / "review-auth.sqlite3"
        self.assertEqual(auth.stat().st_mode & 0o777, 0o600)
        data = auth.read_bytes()
        for value in (session.split("=",1)[1], cookie.split("=",1)[1], state, "synthetic-code",
                      self.oidc["client_secret"]):
            self.assertNotIn(value.encode(), data)


# Browser-enrollment regression tests share the same offline CI entrypoint.
from social_x_oauth import Broker, authorization_url, callback_fields
from social_x_oauth import Config, Store, SCOPES, OAuthBlocked

BROWSER = "a"*64
OTHER = "b"*64

class Fixture:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)
        self.now = 1800000000
        self.publication = {"version": 2, "owner": "a"*64, "account": "example",
                           "x_user_id": "123", "enabled": False,
                           "monthly_cap_microusd": 1000000, "reserve_per_attempt_microusd": 210000,
                           "image": {"enabled": False, "reserve_microusd": 1000000,
                                     "cost_reviewed_until": self.now+86400}}
        self.profile = {"version": 3, "client_id": "synthetic-client", "client_secret": None,
                        "redirect_uri": ORIGIN+"/x/callback", "expected_username": "example",
                        "media_scope": "media"}
        write_private_json(self.path/"x-oauth-media.local.json", self.profile)
        self.requests = []
        self.failure = False
        self.uid = "123"
        self.broker = Broker(self.path, lambda: self.publication, ORIGIN,
                             clock=lambda: self.now, store_factory=self.make_store)

    def make_store(self, path, config):
        return Store(path, config, clock=lambda: self.now, exchange=self.exchange,
                     identity=self.identity)

    def exchange(self, config, form):
        self.requests.append("exchange")
        self.form = form
        if self.failure:
            raise OAuthBlocked("synthetic failure")
        return {"token_type": "bearer", "access_token": "synthetic-access",
                "refresh_token": "synthetic-refresh", "scope": " ".join(sorted(SCOPES|{"media"})),
                "expires_in": 7200}

    def identity(self, method, path, token):
        assert (method, path) == ("GET", "/2/users/me")
        self.requests.append("identity")
        return {"data": {"id": self.uid, "username": "example"}}

    def begin(self, browser=BROWSER):
        result = self.broker.dispatch({"operation": "begin", "browser": browser})
        url = authorization_url(result, ORIGIN)
        return parse_qs(urlsplit(url).query)["state"][0]

    def complete(self, state, browser=BROWSER, code="synthetic-code"):
        return self.broker.dispatch({"operation": "complete", "browser": browser,
                                     "state": state, "code": code})


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture()
        self.addCleanup(self.fx.temp.cleanup)

    def test_exact_identity_and_no_second_paid_attempt(self):
        state = self.fx.begin()
        self.assertEqual(self.fx.requests, [])
        self.assertEqual(self.fx.complete(state), {"status": "authorized"})
        self.assertEqual(self.fx.requests, ["exchange", "identity"])
        self.assertEqual(self.fx.form["redirect_uri"], ORIGIN+"/x/callback")
        self.assertEqual(self.fx.broker.dispatch({"operation": "begin", "browser": BROWSER}),
                         {"status": "authorized"})
        with self.assertRaises(ValueError):
            self.fx.complete(state)
        self.assertEqual(self.fx.requests, ["exchange", "identity"])
        self.assertTrue((self.fx.path/"x-oauth-media.tokens.json").exists())
        self.assertFalse((self.fx.path/"x-oauth.tokens.json").exists())
        self.assertNotIn("synthetic-code", (self.fx.path/"web-enrollment.json").read_text())

    def test_expired_wrong_state_wrong_browser_and_profile(self):
        state = self.fx.begin()
        for value, browser in ((secrets.token_urlsafe(32), BROWSER), (state, OTHER)):
            with self.assertRaises(ValueError):
                self.fx.complete(value, browser)
        self.fx.publication["monthly_cap_microusd"] = 2000000
        with self.assertRaises(ValueError):
            self.fx.complete(state)
        self.fx.publication["monthly_cap_microusd"] = 1000000
        self.fx.now += 301
        with self.assertRaises(ValueError):
            self.fx.complete(state)
        self.assertEqual(self.fx.requests, [])
        self.assertNotEqual(self.fx.begin(), state)

    def test_uncertain_attempt_cannot_retry(self):
        state = self.fx.begin()
        self.fx.failure = True
        with self.assertRaises(OAuthBlocked):
            self.fx.complete(state)
        self.assertEqual(self.fx.requests, ["exchange"])
        for task in (lambda: self.fx.begin(), lambda: self.fx.complete(state)):
            with self.assertRaises(ValueError):
                task()
        self.assertEqual(self.fx.requests, ["exchange"])

    def test_wrong_immutable_id_is_not_persisted(self):
        state = self.fx.begin()
        self.fx.uid = "999"
        with self.assertRaises(OAuthBlocked):
            self.fx.complete(state)
        self.assertFalse((self.fx.path/"x-oauth-media.tokens.json").exists())
        self.assertEqual(self.fx.requests, ["exchange", "identity"])

    def test_declined_is_consumed_without_provider(self):
        state = self.fx.begin()
        self.assertEqual(self.fx.complete(state, code=None), {"status": "declined"})
        self.assertEqual(self.fx.requests, [])
        self.assertNotEqual(self.fx.begin(), state)
        with self.assertRaises(ValueError):
            self.fx.complete(state)

    def test_publication_enabled_or_unreviewed_uri_denied(self):
        self.fx.publication["enabled"] = True
        with self.assertRaises(ValueError):
            self.fx.begin()
        self.fx.publication["enabled"] = False
        self.fx.profile["redirect_uri"] = "https://wrong.example.org/x/callback"
        write_private_json(self.fx.path/"x-oauth-media.local.json", self.fx.profile)
        with self.assertRaises(ValueError):
            self.fx.begin()
        self.assertEqual(self.fx.requests, [])

    def test_no_publication_operation_or_extra_fields(self):
        with self.assertRaises(ValueError):
            self.fx.broker.dispatch({"operation": "publish", "browser": BROWSER})
        with self.assertRaises(ValueError):
            self.fx.broker.dispatch({"operation": "begin", "browser": BROWSER, "url": "https://else"})
        self.assertEqual(self.fx.requests, [])

    def test_callback_query_duplicate_and_unknown(self):
        state = secrets.token_urlsafe(32)
        for q in (f"state={state}&state={state}&code=x", f"state={state}&code=x&extra=y",
                  "state=invalid&code=x", f"state={state}&code="):
            with self.assertRaises((ValueError, OAuthBlocked)):
                callback_fields(q)

    def test_callback_profile_versions(self):
        self.assertTrue(Config(self.fx.profile, media=True).web)
        cfg = self.fx.profile | {"version": 2}
        with self.assertRaises(OAuthBlocked):
            Config(cfg, media=True)
        for uri in ("http://review.example.org/x/callback", "https://review.example.org/x/callback?x=1",
                    "https://review.example.org:443/x/callback", "https://review.example.org/other"):
            with self.assertRaises(OAuthBlocked):
                Config(self.fx.profile | {"redirect_uri": uri}, media=True)


class BrowserAPI:
    def __init__(self, fx): self.fx = fx; self.calls = []
    def available(self): return True
    def request(self, data):
        self.calls.append(data["operation"])
        return self.fx.broker.dispatch(data)


class PortalTests(unittest.TestCase):
    # Reuse the signed-token fixture, not the existing test cases.
    setUpClass = classmethod(OidcTests.setUpClass.__func__)
    tearDown = OidcTests.tearDown
    write_profiles = OidcTests.write_profiles
    call = OidcTests.call
    token = OidcTests.token
    exchange = OidcTests.exchange
    fetch_keys = OidcTests.fetch_keys
    http = OidcTests.http
    find_cookie = OidcTests.find_cookie
    login = OidcTests.login
    callback = OidcTests.callback
    session = OidcTests.session
    state = OidcTests.state
    def setUp(self):
        OidcTests.setUp(self)
        self.fx = Fixture()
        self.addCleanup(self.fx.temp.cleanup)
        self.web = BrowserAPI(self.fx)
        self.app = create_authenticated_app(self.path, clock=lambda: self.now, exchange=self.exchange,
                                            fetch_keys=self.fetch_keys, enrollment=self.web)

    def enroll_session(self):
        status, headers, _ = self.http("/x/enroll")
        self.assertEqual(status, "303 See Other")
        items = {k:v[0] for k,v in parse_qs(urlsplit(dict(headers)["Location"]).query).items()}
        self.nonce = items["nonce"]
        self.verifier_challenge = items["code_challenge"]
        cookie = self.find_cookie(headers, LOGIN_COOKIE)
        status, headers, _ = self.callback(cookie, items["state"])
        self.assertEqual(status, "303 See Other")
        self.assertEqual(dict(headers)["Location"], "/x/enroll")
        return self.find_cookie(headers, SESSION_COOKIE)

    def test_portal_end_to_end_and_no_publication(self):
        session = self.enroll_session()
        status, headers, body = self.http("/x/enroll", cookie=session)
        self.assertEqual(status, "200 OK")
        self.assertEqual(dict(headers)["Referrer-Policy"], "same-origin")
        self.assertEqual(self.web.calls, [])
        csrf = re.search(r"name='csrf' value='([a-f0-9]+)'", body)[1]
        fields = {"csrf": csrf, "confirm": "yes"}
        self.assertEqual(self.http("/x/enroll", method="POST", fields=fields)[0], "403 Forbidden")
        self.assertEqual(self.http("/x/enroll", method="POST", cookie=session, fields=fields,
                                   HTTP_ORIGIN="https://evil.example.org")[0], "403 Forbidden")
        status, headers, _ = self.http("/x/enroll", method="POST", cookie=session,
                                      fields=fields, HTTP_ORIGIN="null")
        self.assertEqual(status, "403 Forbidden")
        self.assertEqual(dict(headers)["Referrer-Policy"], "no-referrer")
        self.assertEqual(self.web.calls, [])
        status, headers, _ = self.http("/x/enroll", method="POST", cookie=session, fields=fields)
        self.assertEqual(status, "303 See Other")
        state = parse_qs(urlsplit(dict(headers)["Location"]).query)["state"][0]
        query = urlencode({"state": state, "code": "synthetic-code"})
        self.assertEqual(self.http("/x/callback", QUERY_STRING=query)[0], "403 Forbidden")
        self.assertEqual(self.web.calls, ["begin"])
        self.assertEqual(self.fx.requests, [])
        status, headers, body = self.http("/x/callback", cookie=session, QUERY_STRING=query)
        self.assertEqual(status, "200 OK")
        self.assertIn("Compte X autorisé", body)
        self.assertEqual(dict(headers)["Referrer-Policy"], "no-referrer")
        self.assertNotIn("synthetic-code", body)
        self.assertNotIn("synthetic-access", body)
        self.assertEqual(self.fx.requests, ["exchange", "identity"])
        self.assertEqual(self.state(), "draft")
        self.assertEqual(self.http("/x/callback", cookie=session, QUERY_STRING=query)[0], "403 Forbidden")
        self.assertEqual(self.fx.requests, ["exchange", "identity"])

    def test_session_purpose_separation(self):
        review_session, _, _ = self.session()
        status, _, _ = self.http("/x/enroll", method="POST", cookie=review_session,
                                 fields={"csrf": "a"*64, "confirm": "yes"})
        self.assertEqual(status, "403 Forbidden")
        self.assertEqual(self.web.calls, [])
        x_session = self.enroll_session()
        self.assertEqual(self.http("/review/"+REVIEW, method="POST", cookie=x_session)[0],
                         "403 Forbidden")
        self.assertEqual(self.state(), "draft")


if __name__ == "__main__":
    unittest.main(verbosity=2)

