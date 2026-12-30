"""Private gateway synthetic tests. Never call a provider."""
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest

from social_gateway import dispatch, handle

OWNER = "a"*64
ID = "b"*32


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)
        profile = self.path / "social.local.json"
        profile.write_text(json.dumps({"version": 1, "owner": OWNER, "account": "example",
            "x_user_id": "123", "enabled": False, "monthly_cap_microusd": 0,
            "reserve_per_attempt_microusd": 210000}))
        profile.chmod(0o600)
        self.draft = {"id": ID, "platform": "x", "account": "example", "body": "Bonjour",
                      "due_at": int(time.time())+600}

    def tearDown(self):
        self.temp.cleanup()

    def request(self, operation, params=None, owner=OWNER):
        return {"version": 1, "operation": operation, "owner": owner,
                "parameters": {} if params is None else params}

    def call(self, operation, params=None, owner=OWNER):
        return dispatch(self.path, self.request(operation, params, owner))

    def test_discover_no_token_needed(self):
        self.assertEqual(self.call("discover"), {"status": "ok", "platform": "x", "account": "example",
                         "publication_enabled": False, "approval": "independent_local"})
        self.assertFalse((self.path / "publications.sqlite3").exists())

    def test_draft_list_status_cancel(self):
        draft = self.call("draft", self.draft)
        self.assertEqual(draft["item"]["state"], "draft")
        self.assertEqual(self.call("draft", self.draft), draft)
        self.assertEqual(self.call("status", {"id": ID}), draft)
        self.assertEqual(self.call("list", {"limit": 10, "offset": 0})["items"], [draft["item"]])
        self.assertEqual(self.call("cancel", {"id": ID})["item"]["state"], "cancelled")

    def test_no_approval_publishing_or_credentials_via_gateway(self):
        for op in ("approve", "publish", "run-once", "token", "shell"):
            self.assertEqual(self.call(op)["status"], "invalid_request")

    def test_owner_and_account_bound(self):
        self.assertEqual(self.call("draft", self.draft, "c"*64)["status"], "not_authorized")
        self.assertEqual(self.call("draft", dict(self.draft, account="other"))["status"], "invalid_request")
        self.assertEqual(self.call("draft", dict(self.draft, path="/tmp/other"))["status"], "invalid_request")
        self.assertFalse((self.path / "publications.sqlite3").exists())

    def test_page_bound(self):
        self.assertEqual(self.call("list", {"limit": 11, "offset": 0})["status"],
                         "invalid_or_unavailable_publication")

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "Linux local peer credentials")
    def test_wire_and_duplicate_key(self):
        for raw, expected in ((json.dumps(self.request("discover")).encode()+b"\n", "ok"),
                              (b'{"version":1,"version":1}\n', "invalid_request"),
                              (b"x"*8193+b"\n", "invalid_request")):
            with _Pair() as (client, server):
                thread = threading.Thread(target=handle, args=(server, self.path, os.getuid()))
                thread.start()
                client.sendall(raw)
                client.settimeout(4)
                with client.makefile("rb") as reader:
                    result = json.loads(reader.readline())
                thread.join(4)
                self.assertFalse(thread.is_alive())
                self.assertEqual(result["status"], expected)

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "Linux local peer credentials")
    def test_wrong_peer_sends_nothing(self):
        with _Pair() as (client, server):
            handle(server, self.path, os.getuid()+1)
            client.settimeout(0.01)
            with self.assertRaises(TimeoutError):
                client.recv(1)


class _Pair:
    def __enter__(self):
        self.sockets = socket.socketpair()
        return self.sockets

    def __exit__(self, *exc):
        for item in self.sockets:
            item.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
