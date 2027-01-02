"""Synthetic, standard-library-only tests of the inert account registry."""
import copy
import unittest
import tempfile
from pathlib import Path
from social_publication import Queue

from social_accounts import parse_registry, plan_legacy_profile

OWNER = "a" * 64


def legacy():
    return {"version": 1, "owner": OWNER, "account": "example", "x_user_id": "123",
            "enabled": True, "monthly_cap_microusd": 1000000,
            "reserve_per_attempt_microusd": 210000}


def mastodon():
    return {"platform": "mastodon", "account": "example", "identity": "social.example.org:123",
            "language": "en", "suspended": True, "cost_mode": "free_candidate",
            "monthly_cap_microusd": 0, "reserve_per_attempt_microusd": 0, "image": None}


class AccountsTest(unittest.TestCase):
    def setUp(self):
        self.old = legacy()
        self.plan = plan_legacy_profile(self.old, language="fr")

    def test_inert_exact_projection(self):
        self.assertEqual(self.old, legacy())
        self.assertIs(self.plan["enabled"], False)
        r = parse_registry(self.plan)
        x = r.resolve(OWNER, "x", "example", "123")
        self.assertEqual((x.language, x.monthly_cap_microusd, x.reserve_per_attempt_microusd),
                         ("fr", 1000000, 210000))
        for args in [("b"*64, "x", "example", "123"), (OWNER, "x", "example", "124"),
                     (OWNER, "mastodon", "example", "123"), (OWNER, "x", "other", "123")]:
            with self.assertRaises(LookupError):
                r.resolve(*args)

    def test_v2_image_and_suspension_preserved(self):
        self.old.update(version=2, enabled=False, image={"enabled": True,
                        "reserve_microusd": 900000, "cost_reviewed_until": 12345})
        before = copy.deepcopy(self.old)
        plan = plan_legacy_profile(self.old, language="en")
        self.assertEqual(self.old, before)
        self.assertEqual(plan["accounts"][0]["image"], before["image"])
        x = parse_registry(plan).accounts[0]
        self.assertTrue(x.suspended)
        self.assertEqual(x.image, (True, 900000, 12345))
        plan["accounts"][0]["image"]["enabled"] = False
        self.assertEqual(self.old, before)

    def test_distinct_platform_and_account(self):
        self.plan["accounts"].append(mastodon())
        self.plan["accounts"].append(mastodon() | {"account":"second", "identity":"other.example.org:123", "suspended":False})
        r = parse_registry(self.plan)
        self.assertFalse(r.is_suspended(r.resolve(OWNER, "x", "example", "123")))
        self.assertTrue(r.is_suspended(r.resolve(OWNER, "mastodon", "example", "social.example.org:123")))
        self.plan["suspended_platforms"] = ["mastodon"]
        r = parse_registry(self.plan)
        self.assertTrue(r.is_suspended(r.accounts[2]))
        self.assertFalse(r.is_suspended(r.accounts[0]))

    def test_duplicate_alias_and_identity_rejected(self):
        for item in [mastodon() | {"identity":"second.example.org:456"},
                     mastodon() | {"account":"renamed"}]:
            p = copy.deepcopy(self.plan)
            p["accounts"] += [mastodon(), item]
            with self.assertRaises(ValueError):
                parse_registry(p)

    def test_paid_budget_not_weakened(self):
        for patch in [{"cost_mode":"free_candidate"}, {"reserve_per_attempt_microusd":0},
                      {"monthly_cap_microusd":True}, {"reserve_per_attempt_microusd":209999}]:
            p = copy.deepcopy(self.plan)
            p["accounts"][0].update(patch)
            with self.assertRaises(ValueError):
                parse_registry(p)
        self.old["monthly_cap_microusd"] = 0
        self.assertEqual(plan_legacy_profile(self.old, language="fr")["accounts"][0]["monthly_cap_microusd"], 0)

    def test_zero_candidate_is_not_paid_activation(self):
        for patch in [{"cost_mode":"paid"}, {"monthly_cap_microusd":1},
                      {"identity":"https://social.example.org:123"}, {"identity":"127.0.0.1:123"},
                      {"platform":"youtube"}, {"secret":"not accepted"}]:
            p = copy.deepcopy(self.plan)
            p["accounts"].append(mastodon() | patch)
            with self.assertRaises(ValueError):
                parse_registry(p)

    def test_disabled_and_strict_schema(self):
        for patch in [{"enabled": True}, {"enabled": 0}, {"version": True}, {"unknown": "x"},
                      {"suspended_platforms":["youtube"]}, {"suspended_platforms":["x","x"]}]:
            with self.assertRaises(ValueError):
                parse_registry(self.plan | patch)
        for language in ["", "FR", "français", None]:
            with self.assertRaises(ValueError):
                plan_legacy_profile(self.old, language=language)
        with self.assertRaises(ValueError):
            plan_legacy_profile(self.old | {"version":2, "image":None}, language="fr")

    def test_existing_receipts_and_pending_digests_unchanged(self):
        class FakeX:
            platform, account, identity = "x", "example", "123"
            def validate(self, text):
                pass
            def publish(self, text):
                return "42"
        with tempfile.TemporaryDirectory() as path:
            q = Queue(Path(path), clock=lambda: 1700000000)
            try:
                adapter = FakeX()
                published = "1" * 32
                draft = "2" * 32
                q.create(OWNER, published, adapter, "Synthetic receipt", 1700000000)
                q.approve(OWNER, published, q.status(OWNER, published)["digest"])
                q.run_one(adapter, owner=OWNER, monthly_cap_microusd=1000000,
                          reserve_per_attempt_microusd=210000)
                q.create(OWNER, draft, adapter, "Synthetic draft", 1700000000)
                before = [q.status(OWNER, key) for key in (published, draft)]
                raw = (Path(path) / "publications.sqlite3").read_bytes()
                value = plan_legacy_profile(self.old, language="fr")
                registry = parse_registry(value)
                for item in before:
                    self.assertEqual(registry.resolve(OWNER, item["platform"], item["account"],
                                                     item["identity"]).target,
                                     (item["platform"], item["account"], item["identity"]))
                self.assertEqual(before[0]["state"], "published")
                self.assertEqual(before[0]["reserved_microusd"], 210000)
                self.assertEqual(before[0]["remote_id"], "42")
                self.assertEqual(before, [q.status(OWNER, key) for key in (published, draft)])
                self.assertEqual(raw, (Path(path) / "publications.sqlite3").read_bytes())
            finally:
                q.close()

    def test_profile_digest_binds_exact_legacy(self):
        other = plan_legacy_profile(self.old | {"enabled": False}, language="fr")
        self.assertNotEqual(other["legacy_profile_digest"], self.plan["legacy_profile_digest"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
