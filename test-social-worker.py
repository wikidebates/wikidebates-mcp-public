"""Offline-only scheduler, activation, locking, and health tests."""
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from social_private import read_private, write_private_json
from social_publication import Queue, Uncertain
from social_worker import (HEALTH_NAME, LOCK_NAME, WorkerBusy, health, run,
                           supervisor_lock, tick, worker_lock)

OWNER = "a" * 64
NOW = 1798675200
ID = "1" * 32
ID2 = "2" * 32


class Fake:
    platform, account, identity = "x", "example", "100"

    def __init__(self):
        self.sent = []
        self.failure = None

    def validate(self, body):
        if not isinstance(body, str) or not body:
            raise ValueError("invalid test")

    def publish(self, body):
        self.sent.append(body)
        if self.failure:
            raise self.failure
        return str(len(self.sent))


class StepStop:
    """Deterministic event stand-in; no sleeps, threads, or external IO."""
    def __init__(self, step, count):
        self.step, self.count = step, count
        self.waits = []

    def is_set(self):
        return len(self.waits) >= self.count

    def wait(self, seconds):
        self.waits.append(seconds)
        self.step(len(self.waits))


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name)
        self.fake = Fake()
        self.now = NOW
        self.enabled = False
        self.cap = 210000
        self.owner = OWNER
        self.reads = 0

    def tearDown(self):
        self.tmp.cleanup()

    def clock(self):
        return self.now

    def config(self, directory):
        self.assertEqual(directory, self.path)
        self.reads += 1
        return {"enabled": self.enabled, "owner": self.owner,
                "monthly_cap_microusd": self.cap,
                "reserve_per_attempt_microusd": 210000}, self.fake

    def add(self, request_id, due, approved=True):
        queue = Queue(self.path, self.clock)
        try:
            row = queue.create(OWNER, request_id, self.fake, "Private example " + request_id, due)
            if approved:
                queue.approve(OWNER, request_id, row["digest"])
        finally:
            queue.close()

    def status(self, request_id):
        queue = Queue(self.path, self.clock)
        try:
            return queue.status(OWNER, request_id)
        finally:
            queue.close()

    def health_status(self):
        path = self.path / HEALTH_NAME
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        content = json.loads(read_private(path))
        self.assertEqual(set(content), {"version", "status", "at"})
        return content["status"]

    def run_steps(self, step, count):
        stop = StepStop(step, count)
        run(self.path, 30, stop, config_loader=self.config, clock=self.clock)
        self.assertEqual(stop.waits, [30] * count)

    def test_hot_pause_resume_and_budget(self):
        self.add(ID, NOW)
        self.add(ID2, NOW)
        states = []
        def step(i):
            states.append(self.health_status())
            if i == 1:
                self.enabled = True
            elif i == 3:
                self.enabled = False
        self.run_steps(step, 4)
        self.assertEqual(states, ["disabled", "published", "budget_blocked", "disabled"])
        self.assertEqual(self.reads, 4)
        self.assertEqual(len(self.fake.sent), 1)
        self.assertEqual(self.status(ID2)["state"], "approved")

    def test_due_time_and_graceful_stop(self):
        self.enabled = True
        self.add(ID, NOW+30)
        self.add(ID2, NOW+30)
        def step(i):
            self.now += 30
        self.run_steps(step, 2)
        self.assertEqual(len(self.fake.sent), 1)
        self.assertEqual(self.status(ID2)["state"], "approved")

    def test_uncertain_freezes_next_item_even_across_restart(self):
        self.add(ID, NOW)
        self.add(ID2, NOW)
        self.enabled = True
        self.cap = 1000000
        self.fake.failure = Uncertain()
        self.run_steps(lambda i: None, 1)
        self.assertEqual(self.health_status(), "uncertain")
        self.fake.failure = None
        self.run_steps(lambda i: None, 1)
        self.assertEqual(self.health_status(), "reconciliation_required")
        self.assertEqual(len(self.fake.sent), 1)

    def test_lifetime_lock_rejects_duplicate_scheduler(self):
        with supervisor_lock(self.path):
            with self.assertRaises(WorkerBusy):
                self.run_steps(lambda i: None, 1)
        self.assertEqual(self.reads, 0)
        self.run_steps(lambda i: None, 1)
        self.assertEqual(self.reads, 1)

    def test_shared_lock_rejects_concurrent_attempt(self):
        with worker_lock(self.path):
            with self.assertRaises(WorkerBusy):
                with worker_lock(self.path):
                    self.fail("duplicate lock")
        with worker_lock(self.path):
            self.assertEqual(tick(self.path, config_loader=self.config, clock=self.clock),
                             {"status": "disabled"})

    def test_symlink_and_insecure_lock_rejected(self):
        target = self.path / "target"
        target.write_text("unchanged")
        lock = self.path / LOCK_NAME
        lock.symlink_to(target)
        with self.assertRaises(OSError):
            with worker_lock(self.path):
                pass
        self.assertEqual(target.read_text(), "unchanged")
        lock.unlink()
        lock.touch(mode=0o600)
        # Deliberately insecure fixture, independent of the test runner umask.
        lock.chmod(0o644)
        with self.assertRaises(PermissionError):
            with worker_lock(self.path):
                pass

    def test_invalid_profile_stops_without_sending_or_leaking(self):
        self.add(ID, NOW)
        def invalid(_):
            raise ValueError("secret invalid profile")
        with self.assertRaises(ValueError):
            run(self.path, 30, threading.Event(), config_loader=invalid, clock=self.clock)
        self.assertEqual(self.health_status(), "blocked")
        self.assertEqual(self.fake.sent, [])
        self.assertNotIn("secret", read_private(self.path / HEALTH_NAME).decode())

    def test_bad_interval_and_preexisting_stop(self):
        with self.assertRaises(ValueError):
            run(self.path, 0, threading.Event(), config_loader=self.config, clock=self.clock)
        stop = threading.Event()
        stop.set()
        run(self.path, 30, stop, config_loader=self.config, clock=self.clock)
        self.assertEqual(self.reads, 0)

    def test_profile_owner_change_cannot_send_previous_owners_post(self):
        self.add(ID, NOW)
        self.enabled, self.owner = True, "b" * 64
        self.run_steps(lambda i: None, 1)
        self.assertEqual(self.health_status(), "idle")
        self.assertEqual(self.status(ID)["state"], "approved")

    def test_health_is_atomic_and_sanitized(self):
        health(self.path, "idle", self.clock)
        self.assertEqual(self.health_status(), "idle")
        with self.assertRaises(ValueError):
            health(self.path, "private text", self.clock)
        self.assertEqual(self.health_status(), "idle")
        self.assertEqual(list(self.path.glob(".social-*")), [])

    def test_real_disabled_profile_requires_no_token_or_ledger(self):
        write_private_json(self.path / "social.local.json", {
            "version": 1, "owner": OWNER, "account": "example", "x_user_id": "100",
            "enabled": False, "monthly_cap_microusd": 0, "reserve_per_attempt_microusd": 210000,
        })
        with worker_lock(self.path), patch("social_x.transport", side_effect=AssertionError):
            self.assertEqual(tick(self.path), {"status": "disabled"})
        self.assertFalse((self.path / "publications.sqlite3").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
