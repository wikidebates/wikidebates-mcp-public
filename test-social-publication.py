"""Offline-only tests: no live API, real credentials or production file access."""
from pathlib import Path
import tempfile
import unittest
import json
import os
import subprocess
import sys
from unittest.mock import patch

from social_publication import Queue, Rejected, Uncertain, MAX_LATE, MAX_FUTURE
from social_x import XAdapter, transport, NoRedirect


OWNER = "a" * 64
OTHER = "b" * 64
ID = "1" * 32
ID2 = "2" * 32
NOW = 1798675200


class Fake:
    platform, account, identity = "x", "example", "100"

    def __init__(self):
        self.calls = []
        self.failure = None

    def validate(self, body):
        if not isinstance(body, str) or not body.strip():
            raise ValueError("invalid")

    def publish(self, body):
        self.calls.append(body)
        if self.failure:
            raise self.failure
        return "123456789"


class Other(Fake):
    platform = "another"
    identity = "urn:example:100"

    def publish(self, body):
        self.calls.append(body)
        return "urn:example:post:1"


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)
        self.now = NOW
        self.queue = Queue(self.path, lambda: self.now)
        self.fake = Fake()

    def tearDown(self):
        self.queue.close()
        self.temp.cleanup()

    def draft(self, request=ID, due=NOW, adapter=None, body="Un exemple de publication."):
        return self.queue.create(OWNER, request, adapter or self.fake, body, due)

    def approved(self, request=ID, due=NOW, adapter=None):
        row = self.draft(request, due, adapter)
        return self.queue.approve(OWNER, request, row["digest"])

    def tick(self, adapter=None, cap=1000000, reserve=210000):
        return self.queue.run_one(adapter or self.fake, owner=OWNER, monthly_cap_microusd=cap,
                                  reserve_per_attempt_microusd=reserve)

    def test_draft_never_sends(self):
        self.draft()
        self.assertEqual(self.tick()["status"], "idle")
        self.assertEqual(self.fake.calls, [])

    def test_approval_and_schedule(self):
        self.approved(due=NOW+60)
        self.assertEqual(self.tick()["status"], "idle")
        self.now += 60
        self.assertEqual(self.tick()["status"], "published")
        self.assertEqual(self.queue.status(OWNER, ID)["remote_id"], "123456789")
        self.assertEqual(self.tick()["status"], "idle")
        self.assertEqual(len(self.fake.calls), 1)

    def test_cancel_prevents_delivery(self):
        self.approved()
        self.assertEqual(self.queue.cancel(OWNER, ID)["state"], "cancelled")
        self.assertEqual(self.queue.cancel(OWNER, ID)["state"], "cancelled")
        self.assertEqual(self.tick()["status"], "idle")

    def test_wrong_digest(self):
        self.draft()
        with self.assertRaises(ValueError):
            self.queue.approve(OWNER, ID, "f"*64)

    def test_wrong_owner(self):
        row = self.draft()
        self.assertEqual(self.queue.list(OTHER), [])
        for fn, args in [(self.queue.status, (OTHER, ID)), (self.queue.cancel, (OTHER, ID)),
                         (self.queue.approve, (OTHER, ID, row["digest"]))]:
            with self.assertRaises(LookupError):
                fn(*args)

    def test_conflicting_id_and_replay(self):
        a = self.draft()
        self.assertEqual(self.draft(), a)
        with self.assertRaises(ValueError):
            self.draft(body="different")
        self.queue.approve(OWNER, ID, a["digest"])
        self.assertEqual(self.tick()["status"], "published")
        self.now += 500
        self.assertEqual(self.draft()["state"], "published")
        self.assertEqual(self.tick()["status"], "idle")

    def test_monthly_cap(self):
        self.approved()
        self.approved(ID2)
        self.assertEqual(self.tick(cap=210000)["status"], "published")
        self.assertEqual(self.tick(cap=210000)["status"], "budget_blocked")
        self.assertEqual(len(self.fake.calls), 1)

    def test_renaming_alias_does_not_reset_provider_identity_budget(self):
        self.approved()
        self.assertEqual(self.tick(cap=210000)["status"], "published")
        self.fake.account = "renamed"
        self.approved(ID2)
        self.assertEqual(self.tick(cap=210000)["status"], "budget_blocked")

    def test_budget_zero(self):
        self.approved()
        self.assertEqual(self.tick(cap=0)["status"], "budget_blocked")
        self.assertEqual(self.fake.calls, [])

    def test_failed_is_not_replayed(self):
        self.approved()
        self.fake.failure = Rejected("secret should never be stored")
        self.assertEqual(self.tick()["status"], "failed")
        self.assertEqual(self.tick()["status"], "idle")
        self.assertNotIn("secret", str(self.queue.status(OWNER, ID)))

    def test_uncertain_is_not_replayed(self):
        self.approved()
        self.fake.failure = Uncertain("private message")
        self.assertEqual(self.tick()["status"], "uncertain")
        self.assertEqual(self.tick()["status"], "reconciliation_required")
        self.assertEqual(len(self.fake.calls), 1)

    def test_interrupted_worker_no_replay_after_restart(self):
        self.approved()
        self.fake.failure = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.tick()
        self.assertEqual(self.queue.status(OWNER, ID)["state"], "sending")
        self.queue.close()
        self.queue = Queue(self.path, lambda: self.now)
        self.assertEqual(self.tick()["status"], "reconciliation_required")
        with self.assertRaises(ValueError):
            self.queue.cancel(OWNER, ID)

    def test_worker_owner_binding(self):
        row = self.queue.create(OTHER, ID, self.fake, "Other owner's post", NOW)
        self.queue.approve(OTHER, ID, row["digest"])
        self.assertEqual(self.tick()["status"], "idle")
        self.assertEqual(self.queue.status(OTHER, ID)["state"], "approved")
        self.assertEqual(self.fake.calls, [])

    def test_batch_review_and_atomic_approval(self):
        self.draft(ID)
        self.draft(ID2, NOW + 100)
        preview = self.queue.review_batch(OWNER, self.fake, [ID2, ID])
        digest = preview["approval_digest"]
        self.assertEqual(preview, self.queue.review_batch(OWNER, self.fake, [ID, ID2]))
        with self.assertRaises(ValueError):
            self.queue.approve_batch(OWNER, self.fake, [ID], digest)
        self.assertEqual(self.queue.status(OWNER, ID)["state"], "draft")
        result = self.queue.approve_batch(OWNER, self.fake, [ID, ID2], digest)
        self.assertTrue(all(x["state"] == "approved" for x in result["items"]))
        self.assertEqual(result, self.queue.approve_batch(OWNER, self.fake, [ID, ID2], digest))

    def test_batch_cancelled_after_review_never_partially_approves(self):
        self.draft(ID)
        self.draft(ID2)
        digest = self.queue.review_batch(OWNER, self.fake, [ID, ID2])["approval_digest"]
        self.queue.cancel(OWNER, ID2)
        with self.assertRaises(ValueError):
            self.queue.approve_batch(OWNER, self.fake, [ID, ID2], digest)
        self.assertEqual(self.queue.status(OWNER, ID)["state"], "draft")

    def test_batch_rejects_wrong_owner_identity_and_duplicates(self):
        self.draft(ID)
        with self.assertRaises(LookupError):
            self.queue.review_batch(OTHER, self.fake, [ID])
        with self.assertRaises(ValueError):
            self.queue.review_batch(OWNER, self.fake, [ID, ID])
        self.fake.identity = "999"
        with self.assertRaises(ValueError):
            self.queue.review_batch(OWNER, self.fake, [ID])

    def test_reconciliation_preserves_cost_and_never_resends(self):
        row = self.approved()
        self.approved(ID2)
        self.fake.failure = Uncertain()
        self.assertEqual(self.tick()["status"], "uncertain")
        self.assertEqual(self.tick()["status"], "reconciliation_required")
        with self.assertRaises(ValueError):
            self.queue.reconcile(OWNER, self.fake, ID, "f"*64)
        receipt = self.queue.reconcile(OWNER, self.fake, ID, row["digest"], "3456")
        self.assertEqual(receipt["state"], "published")
        self.assertEqual(receipt["reserved_microusd"], 210000)
        self.assertEqual(self.tick(cap=210000)["status"], "budget_blocked")
        self.assertEqual(len(self.fake.calls), 1)
        self.fake.failure = None
        self.assertEqual(self.tick()["status"], "published")
        self.assertEqual(len(self.fake.calls), 2)

    def test_reconciliation_confirmed_absence_is_terminal(self):
        row = self.approved()
        self.fake.failure = Uncertain()
        self.tick()
        receipt = self.queue.reconcile(OWNER, self.fake, ID, row["digest"])
        self.assertEqual(receipt["state"], "failed")
        self.assertEqual(receipt["reason"], "operator_confirmed_absence")
        self.assertEqual(self.tick()["status"], "idle")
        with self.assertRaises(ValueError):
            self.queue.approve(OWNER, ID, row["digest"])

    def test_expired_item(self):
        self.approved()
        self.now += MAX_LATE + 1
        self.assertEqual(self.tick()["status"], "idle")
        self.assertEqual(self.queue.status(OWNER, ID)["state"], "expired")

    def test_horizon_and_invalid_id(self):
        for due in (NOW-1, NOW+MAX_FUTURE+1):
            with self.assertRaises(ValueError):
                self.draft(due=due)
        with self.assertRaises(ValueError):
            self.draft(request="../path")

    def test_account_rebinding(self):
        self.approved()
        self.fake.identity = "200"
        self.assertEqual(self.tick()["status"], "idle")
        self.assertEqual(self.fake.calls, [])

    def test_other_network_mock(self):
        other = Other()
        self.approved(adapter=other)
        self.assertEqual(self.tick()["status"], "idle")
        self.assertEqual(self.tick(other)["remote_id"], "urn:example:post:1")

    def test_unsafe_directory(self):
        unsafe = self.path / "unsafe"
        unsafe.mkdir(mode=0o700)
        # Explicit mode: a restrictive supervisor umask would mask 0755.
        unsafe.chmod(0o755)
        with self.assertRaises(PermissionError):
            Queue(unsafe)

    def test_ledger_limit(self):
        self.draft()
        with patch("social_publication.MAX_RECORDS", 1):
            self.assertEqual(self.draft()["id"], ID)
            with self.assertRaises(ValueError):
                self.draft(request=ID2)

    def test_file_mode(self):
        self.assertEqual((self.path / "publications.sqlite3").stat().st_mode & 0o777, 0o600)


class XTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.identity = "100"
        self.response = {"data": {"id": "456"}}
        self.adapter = XAdapter("example", "100", lambda: "synthetic-token", self.request)

    def request(self, method, path, token, body=None):
        self.calls.append((method, path, body))
        if path == "/2/users/me":
            return {"data": {"id": self.identity}}
        return self.response

    def test_fixed_post_and_account(self):
        self.assertEqual(self.adapter.publish("Bonjour"), "456")
        self.assertEqual(self.calls, [("GET", "/2/users/me", None),
                         ("POST", "/2/tweets", {"text": "Bonjour"})])

    def test_identity_mismatch(self):
        self.identity = "101"
        with self.assertRaises(Rejected):
            self.adapter.publish("Bonjour")
        self.assertEqual(len(self.calls), 1)

    def test_missing_receipt(self):
        self.response = {"data": {}}
        with self.assertRaises(Uncertain):
            self.adapter.publish("Bonjour")

    def test_partial_provider_response_is_ambiguous(self):
        self.response = {"data": {"id": "456"}, "errors": [{}]}
        with self.assertRaises(Uncertain):
            self.adapter.publish("Bonjour")

    def test_transport_rejects_nonallowlisted_method(self):
        with patch("social_x.build_opener") as opener:
            with self.assertRaises(ValueError):
                transport("POST", "/other", "synthetic-token")
            opener.assert_not_called()

    def test_redirect_handler_refuses(self):
        self.assertIsNone(NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.org"))

    def test_text_validation(self):
        for bad in ("", " ", "a"*281, "日"*141, "\x00"):
            with self.assertRaises(ValueError):
                self.adapter.validate(bad)
        self.adapter.validate("Éditorial : https://example.org")
        self.assertEqual(self.calls, [])


class CliTests(unittest.TestCase):
    def test_disabled_profile_draft_approval_and_cancel(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            profile = directory / "social.local.json"
            profile.write_text(json.dumps({
                "version": 1, "owner": OWNER, "account": "example",
                "x_user_id": "100", "enabled": False, "monthly_cap_microusd": 0,
                "reserve_per_attempt_microusd": 210000,
            }))
            profile.chmod(0o600)
            def cli(*args, body=None):
                out = subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("social_cli.py")),
                                      "--directory", tmp, *args], input=body, text=True,
                                     timeout=10, capture_output=True, check=True)
                return json.loads(out.stdout)
            self.assertEqual(cli("run-once"), {"status": "disabled"})
            import time
            draft = cli("draft", ID, str(int(time.time())+60), "--text-stdin", body="Bonjour")
            self.assertEqual(draft["state"], "draft")
            self.assertEqual(cli("approve", ID, draft["digest"], "--owner-confirmed")["state"], "approved")
            self.assertEqual(cli("run-once"), {"status": "disabled"})
            self.assertEqual(cli("cancel", ID)["state"], "cancelled")
            second = cli("draft", ID2, str(int(time.time())+60), "--text-stdin", body="Bonsoir")
            ids = json.dumps([ID2])
            preview = cli("review-batch", "--ids-stdin", "--timezone", "Europe/Paris", body=ids)
            self.assertEqual(preview["items"][0]["body"], "Bonsoir")
            self.assertEqual(preview["items"][0]["digest"], second["digest"])
            self.assertEqual(preview["display_timezone"], "Europe/Paris")
            self.assertTrue(preview["items"][0]["due_at_utc"].endswith("+00:00"))
            self.assertEqual(preview["estimated_max_reservation_microusd"], 210000)
            confirmed = cli("approve-batch", preview["approval_digest"], "--ids-stdin", "--owner-confirmed", body=ids)
            self.assertEqual(confirmed["items"][0]["state"], "approved")
            self.assertEqual(cli("run-once"), {"status": "disabled"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
