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


# Offline image-preparation tests.
import base64
from dataclasses import replace
import hashlib
import struct
import unittest
import zlib

from social_image import PNG, inspect_png, prepare_x_upload, parse_x_upload, prepare_x_post


def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def image(width=2, height=2, raw=None, extra=b"", trailing=b"", colour=2, depth=8, interlace=0):
    if raw is None:
        raw = b"\x00" * (1 + width * (3 if colour == 2 else 4)) * height
    return (PNG + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, depth, colour, 0, 0, interlace))
            + extra + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"") + trailing)


class ImageTests(unittest.TestCase):
    def test_exact_png_and_post(self):
        blob = image()
        manifest = inspect_png(blob)
        self.assertEqual((manifest.width, manifest.height, manifest.size, manifest.mime), (2, 2, len(blob), "image/png"))
        self.assertEqual(manifest.sha256, hashlib.sha256(blob).hexdigest())
        payload = prepare_x_upload(blob, manifest)
        self.assertEqual(payload, {"media": base64.b64encode(blob).decode(), "media_category": "tweet_image"})
        self.assertEqual(prepare_x_post("Example", "123"), {"text": "Example", "media": {"media_ids": ["123"]}})

    def test_valid_rgba_and_provenance(self):
        self.assertEqual(inspect_png(image(colour=6, extra=chunk(b"caBX", b"synthetic"))).width, 2)

    def test_mismatch_and_changed_metadata(self):
        blob = image()
        other = image(raw=b"\x00" + b"\x01" * 6 + b"\x00" * 7)
        for candidate in (other, blob[:-1]):
            with self.assertRaises(ValueError):
                prepare_x_upload(candidate, inspect_png(blob))
        with self.assertRaises(ValueError):
            prepare_x_upload(blob, replace(inspect_png(blob), width=3))
        with self.assertRaises(ValueError):
            prepare_x_upload(blob, {"sha256": inspect_png(blob).sha256})

    def test_reject_bad_crc_trailing_truncated_animation_unknown_critical(self):
        blob = bytearray(image())
        blob[-1] ^= 1
        for candidate in (bytes(blob), image(trailing=b"extra"), image()[:-4], b"not PNG",
                          image(extra=chunk(b"acTL", b"fake")), image(extra=chunk(b"ZZZZ", b"fake")),
                          image(extra=chunk(b"IHDR", b"fake")), image(interlace=1), image(depth=16)):
            with self.subTest(candidate=candidate[:20]), self.assertRaises(ValueError):
                inspect_png(candidate)

    def test_bounds_and_deflate(self):
        for candidate in (image(width=4097, raw=b""), image(width=4000, height=4000, raw=b""),
                          image(raw=b"\x00" * 100000), image(raw=b"\x00"), image(raw=b"\x05" + b"\x00" * 13)):
            with self.assertRaises(ValueError):
                inspect_png(candidate)
        with self.assertRaises(ValueError):
            inspect_png(PNG + b"\x00" * 5_000_000)

    def test_media_receipts(self):
        valid = {"id": "123", "expires_after_secs": 3600}
        self.assertEqual(parse_x_upload({"data": valid}), ("123", 3600))
        self.assertEqual(parse_x_upload({"data": valid | {"processing_info": {"state": "succeeded"}}}), ("123", 3600))
        for response in ({}, {"data": valid, "errors": [{"detail": "synthetic"}]},
                         {"data": valid | {"id": "x/1"}}, {"data": valid | {"expires_after_secs": True}},
                         {"data": valid | {"expires_after_secs": 0}},
                         {"data": valid | {"processing_info": {"state": "pending"}}}):
            with self.assertRaises(ValueError):
                parse_x_upload(response)
        for text, media_id in (("Example", "bad"), ("", "123"), ("a" * 281, "123")):
            with self.assertRaises(ValueError):
                prepare_x_post(text, media_id)


from social_image_stage import ImageStage, MAX_CHUNK, STAGE_TTL


class ImageStageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.now = 1800000000
        self.stage = ImageStage(Path(self.temp.name), lambda: self.now)
        self.blob = image()
        self.sha = hashlib.sha256(self.blob).hexdigest()

    def tearDown(self):
        self.stage.close()
        self.temp.cleanup()

    def begin(self):
        return self.stage.begin(OWNER, ID, len(self.blob), self.sha)

    def test_exact_chunk_replay_seal_and_read(self):
        start = self.begin()
        self.assertEqual(self.begin(), start)
        first = self.stage.append(OWNER, ID, 0, self.blob[:15])
        self.assertEqual(self.stage.append(OWNER, ID, 0, self.blob[:15]), first)
        self.stage.append(OWNER, ID, 15, self.blob[15:])
        sealed = self.stage.seal(OWNER, ID)
        self.assertTrue(sealed['sealed'])
        self.assertEqual(self.stage.seal(OWNER, ID), sealed)
        manifest, actual = self.stage.sealed_bytes(OWNER, ID)
        self.assertEqual((manifest.sha256, actual), (self.sha, self.blob))
        self.now += STAGE_TTL
        self.assertEqual(self.stage.collect_expired(), 0)
        with self.assertRaises(ValueError):
            self.stage.abort(OWNER, ID)
        with self.assertRaises(ValueError):
            self.stage.append(OWNER, ID, len(self.blob), b'x')

    def test_owner_wrong_digest_ranges_and_missing_bytes(self):
        self.begin()
        with self.assertRaises(LookupError):
            self.stage.append(OTHER, ID, 0, b'x')
        with self.assertRaises(ValueError):
            self.stage.begin(OTHER, ID, len(self.blob), self.sha)
        with self.assertRaises(ValueError):
            self.stage.append(OWNER, ID, 1, b'x')
        with self.assertRaises(ValueError):
            self.stage.append(OWNER, ID, 0, b'x' * (MAX_CHUNK + 1))
        self.stage.append(OWNER, ID, 0, self.blob[:15])
        for offset, part in ((0, b'y'), (14, b'xy')):
            with self.assertRaises(ValueError):
                self.stage.append(OWNER, ID, offset, part)
        with self.assertRaises(ValueError):
            self.stage.seal(OWNER, ID)
        with self.assertRaises(ValueError):
            self.stage.sealed_bytes(OWNER, ID)
        self.stage.append(OWNER, ID, 15, b'x' * (len(self.blob) - 15))
        with self.assertRaises(ValueError):
            self.stage.seal(OWNER, ID)

    def test_expiry_and_quota(self):
        for i in range(4):
            self.stage.begin(OWNER, f'{i:032x}', 5_000_000, self.sha)
        with self.assertRaises(ValueError):
            self.stage.begin(OWNER, ID, 5_000_000, self.sha)
        self.now += STAGE_TTL
        with self.assertRaises(ValueError):
            self.stage.append(OWNER, '0' * 32, 0, b'x')
        self.assertEqual(self.stage.collect_expired(), 4)
        self.begin()
        self.stage.abort(OWNER, ID)
        with self.assertRaises(ValueError):
            self.stage.status(OWNER, ID)
        with self.assertRaises(ValueError):
            self.begin()


class ImagePublicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.queue = Queue(Path(self.temp.name), lambda: NOW)
        self.profile = {'enabled': True, 'reserve_microusd': 250000, 'cost_reviewed_until': NOW + 1000}
        self.requests = []
        self.responses = [ {'data': {'id': '100'}}, {'data': {'id': '200','expires_after_secs': 900}},
                           {'data': {'id':'200'}}, {'data': {'id':'300'}} ]
        def request(method, path, token, body=None):
            self.requests.append((method,path,token,body))
            self.assertEqual(self.queue.status(OWNER, ID)['state'], 'sending')
            result = self.responses.pop(0)
            if isinstance(result, Exception):
                raise result
            return result
        self.adapter = XAdapter('example','100',lambda: self.fail('text token used'),
                                image_profile=self.profile, image_token_source=lambda:'synthetic-media-token',
                                image_request=request, clock=lambda: NOW, monotonic=lambda: 0)
        self.blob = image()
        self.item = self.queue.create_image(OWNER, ID, self.adapter, 'Example caption', NOW, '7'*32,
                                            inspect_png(self.blob), self.blob, 'Synthetic alt', True)

    def tearDown(self):
        self.queue.close()
        self.temp.cleanup()

    def confirm(self):
        review = self.queue.request_review(OWNER, self.adapter, '8'*32, [ID], '9'*64)
        self.assertIsNone(review['approved_at'])
        self.queue.confirm_review(OWNER,self.adapter,'8'*32,review['approval_digest'],'9'*64)

    def run_one(self, cap=250000):
        return self.queue.run_one(self.adapter, owner=OWNER,monthly_cap_microusd=cap,reserve_per_attempt_microusd=210000)

    def test_exact_browser_review_claim_and_media_post(self):
        with self.assertRaises(ValueError):
            self.queue.approve(OWNER,ID,self.item['digest'])
        with self.assertRaises(ValueError):
            self.queue.review_batch(OWNER,self.adapter,[ID])
        self.assertEqual(self.run_one()['status'],'idle')
        self.confirm()
        self.assertEqual(self.run_one(249999)['status'],'budget_blocked')
        self.assertFalse(self.requests)
        outcome=self.run_one()
        self.assertEqual(outcome,{'status':'published','id':ID,'remote_id':'300'})
        self.assertEqual(self.queue.status(OWNER,ID)['reserved_microusd'],250000)
        self.assertEqual([x[:2] for x in self.requests],[('GET','/2/users/me'),('POST','/2/media/upload'),('POST','/2/media/metadata'),('POST','/2/tweets')])
        self.assertEqual(base64.b64decode(self.requests[1][3]['media']),self.blob)
        self.assertEqual(self.requests[2][3],{'id':'200','metadata':{'alt_text':{'text':'Synthetic alt'}}})
        self.assertEqual(self.requests[3][3],{'text':'Example caption','media':{'media_ids':['200']},'made_with_ai':True})
        self.assertEqual(self.run_one()['status'],'idle')

    def test_wrong_identity_no_upload(self):
        self.confirm(); self.responses[0]={'data':{'id':'999'}}
        self.assertEqual(self.run_one()['status'],'failed')
        self.assertEqual(len(self.requests),1)

    def test_pending_media_no_post_and_no_retry(self):
        self.confirm(); self.responses[1]={'data':{'id':'200','expires_after_secs':900,'processing_info':{'state':'pending'}}}
        self.assertEqual(self.run_one()['status'],'uncertain')
        self.assertEqual(len(self.requests),2)
        self.assertEqual(self.run_one()['status'],'reconciliation_required')
        self.assertEqual(len(self.requests),2)

    def test_metadata_ambiguous_no_text_fallback(self):
        self.confirm(); self.responses[2]={'data':{'id':'other'}}
        self.assertEqual(self.run_one()['status'],'uncertain')
        self.assertEqual(len(self.requests),3)

    def test_cost_or_activation_change_fails_closed(self):
        self.confirm(); self.profile['reserve_microusd']=260000
        self.assertEqual(self.run_one(1000000)['status'],'blocked')
        self.profile['reserve_microusd']=250000;self.profile['enabled']=False
        self.assertEqual(self.run_one(1000000)['status'],'blocked')
        self.assertFalse(self.requests)

    def test_missing_image_cannot_fall_back_to_text(self):
        self.confirm(); self.queue.db.execute('DELETE FROM publication_images WHERE id=?',(ID,))
        with self.assertRaises(ValueError):
            self.run_one()
        self.assertFalse(self.requests)

    def test_changed_attachment_cannot_be_approved(self):
        review = self.queue.request_review(OWNER,self.adapter,'8'*32,[ID],'9'*64)
        self.queue.db.execute('UPDATE publication_images SET alt=? WHERE id=?',('altered',ID))
        with self.assertRaises(ValueError):
            self.queue.confirm_review(OWNER,self.adapter,'8'*32,review['approval_digest'],'9'*64)
        self.assertFalse(self.requests)


if __name__ == "__main__":
    unittest.main(verbosity=2)

