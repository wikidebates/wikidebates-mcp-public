"""Offline-only tests; all provider operations are injected."""
import io
from urllib.error import HTTPError, URLError
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from social_mastodon import MastodonAdapter, NoRedirect, hostname, transport, VERIFY, POST
from social_publication import Queue, Rejected, Uncertain


class Provider:
    def __init__(self, identity="123", outcome=None):
        self.identity = identity
        self.outcome = outcome
        self.calls = []

    def __call__(self, host, method, path, token, body=None):
        self.calls.append((host, method, path, body))
        if method == "GET":
            return {"id": self.identity}
        if isinstance(self.outcome, Exception):
            raise self.outcome
        if self.outcome is not None:
            return self.outcome
        return {"id": "456", "account": {"id": "123"}, "visibility": "public"}


def adapter(provider, host="social.example"):
    return MastodonAdapter("demo", host, "123", lambda: "synthetic-token", provider)


class MastodonTests(unittest.TestCase):
    def test_validate_is_offline(self):
        p = Provider()
        a = adapter(p)
        a.validate("Un texte avec un lien https://example.com")
        self.assertEqual(p.calls, [])
        for bad in ["", " ", "x" * 501, "a\x00b", "\ud800"]:
            with self.assertRaises(ValueError):
                a.validate(bad)

    def test_identity_binds_instance(self):
        self.assertNotEqual(adapter(Provider()).identity, adapter(Provider(), "other.example").identity)

    def test_reject_unsafe_hostname(self):
        for bad in ["https://example.com", "127.0.0.1", "localhost", "social.example:443",
                    "a.example/path", "a.example@b.example", "a.example.", "-x.example"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                hostname(bad)

    def test_identity_preflight_mismatch(self):
        p = Provider(identity="999")
        with self.assertRaises(Rejected):
            adapter(p).publish("test")
        self.assertEqual([x[1] for x in p.calls], ["GET"])

    def test_preflight_exception_prevents_post(self):
        def fail(*args):
            raise TimeoutError("synthetic")
        with self.assertRaises(Rejected):
            adapter(fail).publish("test")

    def test_correct_account_and_exact_text(self):
        p = Provider()
        self.assertEqual(adapter(p).publish("débat"), "456")
        self.assertEqual(p.calls, [("social.example", "GET", VERIFY, None),
                                  ("social.example", "POST", POST, {"status": "débat", "visibility": "public"})])

    def test_bad_receipts_remain_uncertain(self):
        for bad in [{}, {"id": "456"}, {"id": "456", "account": {"id": "999"}, "visibility": "public"},
                    {"id": "456", "account": {"id": "123"}, "visibility": "private"}]:
            p = Provider(outcome=bad)
            with self.assertRaises(Uncertain):
                adapter(p).publish("test")
            self.assertEqual(len(p.calls), 2)

    def test_no_retry_after_ambiguous_post(self):
        p = Provider(outcome=Uncertain("synthetic"))
        with self.assertRaises(Uncertain):
            adapter(p).publish("test")
        self.assertEqual(len(p.calls), 2)

    def test_transport_refuses_nonallowlisted_method_before_io(self):
        with patch("social_mastodon.build_opener") as opener:
            with self.assertRaises(ValueError):
                transport("social.example", "DELETE", POST, "synthetic-token")
            opener.assert_not_called()

    def test_transport_refuses_redirect(self):
        self.assertIsNone(NoRedirect().redirect_request(None, None, 302, "", {}, "https://other.example"))

    def test_transport_status_and_json_handling(self):
        class Response(io.BytesIO):
            status = 200
        for raw in [b'{"id":"123","id":"456"}', b'[]', b'not-json', b'x' * 131073]:
            with patch("social_mastodon.build_opener") as factory:
                factory.return_value.open.return_value = Response(raw)
                with self.assertRaises(Uncertain):
                    transport("social.example", "GET", VERIFY, "synthetic-token")
                self.assertEqual(factory.return_value.open.call_count, 1)
        with patch("social_mastodon.build_opener") as factory:
            factory.return_value.open.return_value = Response(b'{"id":"123"}')
            self.assertEqual(transport("social.example", "GET", VERIFY, "synthetic-token"), {"id": "123"})
            req = factory.return_value.open.call_args.args[0]
            self.assertEqual(req.full_url, "https://social.example" + VERIFY)
            self.assertEqual(req.get_header("Authorization"), "Bearer synthetic-token")

    def test_transport_no_retry_and_status_classification(self):
        for error, expected in [(HTTPError("https://social.example", 429, "", {}, None), Rejected),
                                (HTTPError("https://social.example", 503, "", {}, None), Uncertain),
                                (URLError("synthetic"), Uncertain)]:
            with patch("social_mastodon.build_opener") as factory:
                factory.return_value.open.side_effect = error
                with self.assertRaises(expected):
                    transport("social.example", "POST", POST, "synthetic-token", {"status": "test"})
                self.assertEqual(factory.return_value.open.call_count, 1)

    def test_queue_uncertainty_and_identity_scope(self):
        now = [1800000000]
        owner = "a" * 64
        p = Provider(outcome=Uncertain("synthetic"))
        a = adapter(p)
        with tempfile.TemporaryDirectory() as d:
            q = Queue(Path(d), lambda: now[0])
            try:
                for i in ("1", "2"):
                    draft = q.create(owner, i * 32, a, "test " + i, now[0] + 30)
                    q.approve(owner, draft["id"], draft["digest"])
                now[0] += 31
                kwargs = dict(owner=owner, monthly_cap_microusd=2, reserve_per_attempt_microusd=1)
                self.assertEqual(q.run_one(a, **kwargs)["status"], "uncertain")
                self.assertEqual(q.run_one(a, **kwargs)["status"], "reconciliation_required")
                self.assertEqual(len(p.calls), 2)
                self.assertEqual(q.run_one(adapter(Provider(), "other.example"), **kwargs)["status"], "idle")
            finally:
                q.close()


if __name__ == "__main__":
    import os
    os.umask(0o077)
    unittest.main(verbosity=2)
