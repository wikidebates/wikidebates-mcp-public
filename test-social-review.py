"""Offline-only independent owner-review tests; no real authentication or network."""
import hashlib
import base64
import struct
import zlib
from io import BytesIO
import json
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile
import threading
import time
import unittest
from urllib.parse import urlencode
from unittest.mock import patch

from social_gateway import dispatch
from social_private import write_private_json
from social_publication import Queue, REVIEW_TTL
from social_review import create_app

OWNER = "a" * 64
SUBJECT = "oidc|synthetic-owner"
ID = "1" * 32
ID2 = "2" * 32
REVIEW = "3" * 32
ORIGIN = "https://review.example.org"


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)
        self.now = int(time.time())
        self.cfg = {"version": 1, "owner": OWNER, "account": "example", "x_user_id": "123",
                    "enabled": False, "monthly_cap_microusd": 0, "reserve_per_attempt_microusd": 210000}
        self.review = {"version": 1, "enabled": True, "origin": ORIGIN, "timezone": "Europe/Paris",
                       "csrf_key": secrets.token_hex(32),
                       "subject_sha256": hashlib.sha256(SUBJECT.encode()).hexdigest()}
        self.oidc = {"version": 1, "enabled": True, "issuer": "https://example.auth0.com/",
                     "client_id": "review-client", "mcp_client_id": "mcp-client",
                     "client_secret": secrets.token_urlsafe(32)}
        self.write_profiles()
        self.app = create_app(self.path)
        self.assertEqual(self.call("draft", {"id": ID, "platform": "x", "account": "example",
            "body": "<script>alert(1)</script> Bonjour & bonsoir", "due_at": self.now+600})["status"], "ok")
        self.assertEqual(self.call("draft", {"id": ID2, "platform": "x", "account": "example",
            "body": "Second texte", "due_at": self.now+900})["status"], "ok")

    def tearDown(self):
        self.temp.cleanup()

    def write_profiles(self):
        write_private_json(self.path / "social.local.json", self.cfg)
        write_private_json(self.path / "social-review.local.json", self.review)
        write_private_json(self.path / "social-review-oidc.local.json", self.oidc)

    def call(self, operation, params, owner=OWNER):
        return dispatch(self.path, {"version": 1, "operation": operation, "owner": owner, "parameters": params})

    def request(self, ids=None):
        return self.call("request_review", {"id": REVIEW, "ids": ids if ids is not None else [ID, ID2]})

    def state(self, item=ID):
        return self.call("status", {"id": item})["item"]["state"]

    def http(self, method="GET", fields=None, **changes):
        status = {}
        raw = urlencode(fields).encode("ascii") if fields is not None else b""
        environ = {"wsgi.url_scheme": "https", "HTTP_HOST": "review.example.org", "SCRIPT_NAME": "",
                   "QUERY_STRING": "", "REMOTE_USER": SUBJECT, "AUTH_TYPE": "oidc",
                   "PATH_INFO": "/review/"+REVIEW, "REQUEST_METHOD": method, "HTTP_ORIGIN": ORIGIN,
                   "HTTP_SEC_FETCH_SITE": "same-origin", "CONTENT_TYPE": "application/x-www-form-urlencoded",
                   "CONTENT_LENGTH": str(len(raw)), "wsgi.input": BytesIO(raw)}
        environ.update(changes)
        def start_response(code, headers):
            status.update(code=code, headers=dict(headers))
        body = b"".join(self.app(environ, start_response)).decode()
        return status["code"], status["headers"], body

    def form(self):
        code, _, body = self.http()
        self.assertEqual(code, "200 OK")
        return {"digest": re.search(r"name='digest' value='([a-f0-9]+)'", body)[1],
                "csrf": re.search(r"name='csrf' value='([a-f0-9]+)'", body)[1], "confirm": "yes"}

    def test_browser_form_referrer_policy_preserves_origin_check(self):
        self.request()
        code, headers, body = self.http()
        self.assertEqual(code, "200 OK")
        self.assertEqual(headers["Referrer-Policy"], "same-origin")
        self.assertIn("form-action 'self'", headers["Content-Security-Policy"])
        fields = self.form()
        for origin in ("null", "https://evil.example.org"):
            code, headers, _ = self.http("POST", fields, HTTP_ORIGIN=origin)
            self.assertEqual(code, "403 Forbidden")
            self.assertEqual(headers["Referrer-Policy"], "no-referrer")
            self.assertEqual(self.state(), "draft")
        code, headers, _ = self.http("POST", fields)
        self.assertEqual(code, "200 OK")
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(self.state(), "approved")

    def test_gateway_only_creates_review_and_repeated_request_is_stable(self):
        result = self.request()
        self.assertEqual(result["status"], "ok")
        r = result["review"]
        self.assertEqual(r["review_url"], ORIGIN+"/review/"+REVIEW)
        self.assertEqual(r["count"], 2)
        self.assertIsNone(r["approved_at"])
        self.assertEqual(r["expires_at"]-r["created_at"], REVIEW_TTL)
        self.assertEqual(self.request([ID2, ID]), result)
        self.assertEqual(self.call("discover", {})["approval"], "independent_browser")
        for op in ("approve", "confirm_review", "publish", "run-once"):
            self.assertEqual(self.call(op, {})["status"], "invalid_request")
        self.assertEqual(self.state(), "draft")

    def test_unauthenticated_link_and_forged_headers_never_show_content(self):
        self.request()
        for changes in ({"REMOTE_USER": ""}, {"REMOTE_USER": "another-owner"},
                        {"AUTH_TYPE": "", "HTTP_AUTHORIZATION": "Bearer fake"},
                        {"REMOTE_USER": "", "HTTP_REMOTE_USER": SUBJECT, "HTTP_AUTH_TYPE": "oidc"},
                        {"wsgi.url_scheme": "http"}, {"HTTP_HOST": "evil.example.org"},
                        {"QUERY_STRING": "token=test"}):
            code, headers, body = self.http(**changes)
            self.assertEqual(code, "403 Forbidden")
            self.assertNotIn("Bonjour", body)
            self.assertEqual(headers["Cache-Control"], "no-store, private, max-age=0")
        self.assertEqual(self.state(), "draft")

    def test_get_displays_escaped_content_offset_and_budget_but_does_not_approve(self):
        self.request()
        code, headers, page = self.http()
        self.assertEqual(code, "200 OK")
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt; Bonjour &amp; bonsoir", page)
        self.assertNotIn("<script>", page)
        self.assertIn("Europe/Paris", page)
        self.assertIn("0.420000 USD", page)
        self.assertIn("Suspendue", page)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(self.state(), "draft")

    def test_independent_explicit_post_approves_once_no_provider_call(self):
        self.request()
        fields = self.form()
        with patch("social_x.transport", side_effect=AssertionError("network not allowed")):
            code, _, page = self.http("POST", fields)
            self.assertEqual(code, "200 OK")
            self.assertIn("Campagne autorisée", page)
        self.assertEqual(self.state(), "approved")
        self.assertEqual(self.state(ID2), "approved")
        self.assertTrue(self.request()["review"]["approved_at"])
        self.assertEqual(self.http("POST", fields)[0], "403 Forbidden")
        self.assertEqual(self.http()[0], "403 Forbidden")

    def test_csrf_origin_explicit_checkbox_and_method_all_required(self):
        self.request()
        fields = self.form()
        for changes in ({"HTTP_ORIGIN": ""}, {"HTTP_ORIGIN": "https://evil.example.org"},
                        {"HTTP_SEC_FETCH_SITE": "cross-site"}, {"CONTENT_TYPE": "application/json"},
                        {"CONTENT_LENGTH": "513"}, {"REMOTE_USER": ""}):
            self.assertEqual(self.http("POST", fields, **changes)[0], "403 Forbidden")
        for modified in (dict(fields, confirm="no"), dict(fields, digest="f"*64),
                         dict(fields, csrf="0"*64), dict(fields, extra="yes")):
            self.assertEqual(self.http("POST", modified)[0], "403 Forbidden")
        self.assertEqual(self.http("PUT", fields)[0], "404 Not Found")
        self.assertEqual(self.state(), "draft")

    def test_csrf_duplicate_field_refused(self):
        self.request()
        fields = self.form()
        raw = (urlencode(fields)+"&confirm=yes").encode()
        self.assertEqual(self.http("POST", fields, CONTENT_LENGTH=str(len(raw)),
                                   **{"wsgi.input": BytesIO(raw)})[0], "403 Forbidden")
        self.assertEqual(self.state(), "draft")

    def test_expired_review(self):
        self.request()
        fields = self.form()
        future = self.now + REVIEW_TTL + 10
        with patch("social_review.Queue", side_effect=lambda d: Queue(d, lambda: future)):
            self.assertEqual(self.http("POST", fields)[0], "403 Forbidden")
        self.assertEqual(self.state(), "draft")

    def test_cancelled_item_blocks_whole_batch(self):
        self.request()
        fields = self.form()
        self.call("cancel", {"id": ID2})
        self.assertEqual(self.http("POST", fields)[0], "403 Forbidden")
        self.assertEqual(self.state(), "draft")
        self.assertEqual(self.state(ID2), "cancelled")

    def test_budget_identity_or_review_profile_change_requires_new_request(self):
        self.request()
        fields = self.form()
        for key, value in [("monthly_cap_microusd", 1000000), ("account", "renamed"), ("enabled", True)]:
            previous = self.cfg[key]
            self.cfg[key] = value
            self.write_profiles()
            self.assertEqual(self.http("POST", fields)[0], "403 Forbidden")
            self.cfg[key] = previous
            self.write_profiles()
        self.review["enabled"] = False
        self.write_profiles()
        self.assertEqual(self.http("POST", fields)[0], "403 Forbidden")
        self.assertEqual(self.state(), "draft")

    def test_review_id_collision_owner_mismatch_and_duplicate_ids(self):
        self.request()
        self.assertNotEqual(self.request([ID])["status"], "ok")
        self.assertNotEqual(self.request([ID, ID])["status"], "ok")
        self.assertEqual(self.call("request_review", {"id": REVIEW, "ids": [ID, ID2]}, "b"*64)["status"],
                         "not_authorized")
        self.assertEqual(self.state(), "draft")

    def test_no_review_profile_no_link(self):
        (self.path / "social-review.local.json").unlink()
        self.assertNotEqual(self.request()["status"], "ok")
        self.assertEqual(self.call("discover", {})["approval"], "independent_local")
        self.assertEqual(self.http()[0], "403 Forbidden")
        self.assertEqual(self.state(), "draft")

    def test_missing_oidc_profile_never_issues_browser_link(self):
        (self.path / "social-review-oidc.local.json").unlink()
        self.assertNotEqual(self.request()["status"], "ok")
        self.assertEqual(self.call("discover", {})["approval"], "independent_local")
        self.assertEqual(self.state(), "draft")

    def test_double_confirm_concurrent_only_one_succeeds(self):
        self.request()
        fields = self.form()
        barrier = threading.Barrier(2)
        codes = []
        def attempt():
            barrier.wait(timeout=5)
            codes.append(self.http("POST", fields)[0])
        threads = [threading.Thread(target=attempt) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(6)
            self.assertFalse(t.is_alive())
        self.assertEqual(sorted(codes), ["200 OK", "403 Forbidden"])
        self.assertEqual(self.state(), "approved")

    def stage_image(self):
        from social_image import PNG
        def chunk(kind,data):
            return struct.pack('>I',len(data))+kind+data+struct.pack('>I',zlib.crc32(kind+data))
        blob=PNG+chunk(b'IHDR',struct.pack('>IIBBBBB',2,2,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(b'\x00'*14))+chunk(b'IEND',b'')
        upload='4'*32; draft='5'*32
        params={'id':upload,'size':len(blob),'sha256':hashlib.sha256(blob).hexdigest()}
        self.assertNotEqual(self.call('image_begin',params)['status'],'ok')
        self.cfg.update(version=2,enabled=True,monthly_cap_microusd=1000000,
                        image={'enabled':True,'reserve_microusd':250000,'cost_reviewed_until':self.now+1000})
        self.write_profiles()
        self.assertEqual(self.call('image_begin',params,'d'*64)['status'],'not_authorized')
        self.assertEqual(self.call('image_begin',params)['status'],'ok')
        chunk_params={'id':upload,'offset':0,'chunk_b64':base64.b64encode(blob).decode('ascii')}
        before=self.call('image_append',chunk_params)
        self.assertEqual(before['status'],'ok')
        self.assertEqual(self.call('image_append',chunk_params),before)
        self.assertNotIn('payload',before['stage'])
        sealed=self.call('image_seal',{'id':upload})
        self.assertEqual(sealed['stage']['width'],2)
        args={'id':draft,'platform':'x','account':'example','body':'Caption','due_at':self.now+100,'upload_id':upload,
              'alt':'Image <script> synthetic','ai':True}
        receipt=self.call('draft_image',args)
        self.assertEqual(receipt['status'],'ok')
        self.assertEqual(receipt['item']['image']['sha256'],params['sha256'])
        self.assertEqual(receipt['item']['state'],'draft')
        self.assertEqual(self.call('draft_image',args),receipt)
        self.assertNotEqual(self.call('draft_image',dict(args,alt='changed'))['status'],'ok')
        self.assertNotEqual(self.call('image_begin',params)['status'],'ok')
        return draft,blob

    def test_exact_image_review_requires_browser_and_does_not_send(self):
        draft,blob=self.stage_image()
        self.assertNotEqual(self.call('request_review',{'id':'6'*32,'ids':[ID,draft]})['status'],'ok')
        self.assertEqual(self.request([draft])['status'],'ok')
        code,headers,page=self.http(REMOTE_USER='')
        self.assertEqual(code,'403 Forbidden')
        self.assertNotIn(base64.b64encode(blob).decode(),page)
        code,headers,page=self.http()
        self.assertEqual(code,'200 OK')
        self.assertIn('data:image/png;base64,'+base64.b64encode(blob).decode(),page)
        self.assertIn('img-src data:',headers['Content-Security-Policy'])
        self.assertIn("script-src 'none'",headers['Content-Security-Policy'])
        self.assertIn('0.250000 USD',page)
        self.assertIn('Image &lt;script&gt; synthetic',page)
        self.assertNotIn('<script>',page)
        self.assertEqual(self.state(draft),'draft')
        fields=self.form()
        with patch('social_x.image_transport', side_effect=AssertionError('network not allowed')):
            self.assertEqual(self.http('POST',fields)[0],'200 OK')
        self.assertEqual(self.state(draft),'approved')
        self.assertEqual(self.http('POST',fields)[0],'403 Forbidden')

    def test_image_preview_rejects_altered_content(self):
        draft,blob=self.stage_image()
        self.assertEqual(self.request([draft])['status'],'ok')
        fields=self.form()
        with sqlite3.connect(self.path/'publications.sqlite3') as db:
            db.execute('UPDATE publication_images SET payload=? WHERE id=?',(blob[:-1]+b'x',draft))
        self.assertEqual(self.http('POST',fields)[0],'403 Forbidden')
        self.assertEqual(self.state(draft),'draft')

    def test_schema_v1_migration_keeps_existing_drafts(self):
        # Reconstruct a v1 ledger using the unchanged publications table.
        with sqlite3.connect(self.path / "publications.sqlite3") as db:
            db.execute("DROP TABLE publication_images")
            db.execute("DROP TABLE campaign_reviews")
            db.execute("PRAGMA user_version=1")
        self.assertEqual(self.state(), "draft")
        self.assertEqual(self.request()["status"], "ok")
        with sqlite3.connect(self.path / "publications.sqlite3") as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)

