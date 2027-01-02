"""Private gateway synthetic tests. Never call a provider."""
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
from types import SimpleNamespace
import tempfile
import threading
import time
import unittest

from social_gateway import dispatch, handle, validate_activation, socket_metadata_matches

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

    def test_split_activation_requires_distinct_uid_and_single_named_descriptor(self):
        env = {"LISTEN_PID": "123", "LISTEN_FDS": "1", "LISTEN_FDNAMES": "social"}
        self.assertEqual(validate_activation("/run/example-social", 1201, 1203, env, 1202, 123), Path("/run/example-social"))
        for uid, gid, bad_env in ((1202, 1203, env), (0, 1203, env), (1201, 0, env),
                                  (1201, 1203, dict(env, LISTEN_PID="124")),
                                  (1201, 1203, dict(env, LISTEN_FDS="2")),
                                  (1201, 1203, dict(env, LISTEN_FDNAMES="other"))):
            with self.assertRaises(PermissionError):
                validate_activation("/run/example-social", uid, gid, bad_env, 1202, 123)
        for path in ("/tmp/example", "/run/a/b", "/run/../example", "/run/a b"):
            with self.assertRaises(ValueError):
                validate_activation(path, 1201, 1203, env, 1202, 123)

    def test_split_socket_metadata_refuses_wrong_owner_mode_group(self):
        parent = dict(st_mode=stat.S_IFDIR | 0o750, st_uid=0, st_gid=1203)
        node = dict(st_mode=stat.S_IFSOCK | 0o660, st_uid=1202, st_gid=1203, st_nlink=1)
        self.assertTrue(socket_metadata_matches(SimpleNamespace(**parent), SimpleNamespace(**node), 1202, 1203))
        for change in ({"st_uid": 1201}, {"st_gid": 1204}, {"st_mode": stat.S_IFSOCK | 0o666}, {"st_nlink": 2}):
            self.assertFalse(socket_metadata_matches(SimpleNamespace(**parent), SimpleNamespace(**(node | change)), 1202, 1203))
        self.assertFalse(socket_metadata_matches(SimpleNamespace(**(parent | {"st_uid": 1201})), SimpleNamespace(**node), 1202, 1203))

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
    def test_image_chunk_only_extended_frame(self):
        profile = self.path / "social.local.json"
        cfg = json.loads(profile.read_text())
        cfg.update(version=2, image={"enabled": False, "reserve_microusd": 500000,
                                    "cost_reviewed_until": int(time.time())+3600})
        profile.write_text(json.dumps(cfg))
        part = b"x"*65536
        begin = {"id": ID, "size": len(part), "sha256": hashlib.sha256(part).hexdigest()}
        self.assertEqual(self.call("image_begin", begin)["status"], "ok")

        def wire(request):
            with _Pair() as (client, server):
                thread = threading.Thread(target=handle, args=(server, self.path, os.getuid()))
                thread.start()
                client.sendall(json.dumps(request).encode()+b"\n")
                client.settimeout(4)
                with client.makefile("rb") as reader:
                    result = json.loads(reader.readline())
                thread.join(4)
                self.assertFalse(thread.is_alive())
                return result["status"]

        append = {"id": ID, "offset": 0, "chunk_b64": base64.b64encode(part).decode()}
        self.assertEqual(wire(self.request("image_append", append, "c"*64)), "not_authorized")
        self.assertEqual(wire(self.request("image_append", append)), "ok")
        self.assertEqual(wire(self.request("image_append", append)), "ok")
        self.assertEqual(wire(self.request("draft", dict(self.draft, body="x"*9000))), "invalid_request")
        self.assertEqual(self.call("image_abort", {"id": ID})["status"], "ok")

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

