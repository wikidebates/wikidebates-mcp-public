"""Private persistent scheduler. No provider traffic when disabled.

The supervisor must use an unprivileged account and an explicit private directory.
The configured interval is the minimum time between completed ticks.
"""
import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import signal
import stat
import sys
import threading
import time

from social_private import write_private_json
from social_publication import Queue, _secure_directory, _secure_file, _integer

LOCK_NAME = "publication-worker.lock"
HEALTH_NAME = "publication-worker.health.json"
STATES = {"disabled", "idle", "budget_blocked", "published", "failed",
          "uncertain", "reconciliation_required", "blocked"}


class WorkerBusy(Exception):
    pass


@contextmanager
def _lock_file(directory, name):
    directory = Path(directory).absolute()
    _secure_directory(directory)
    path = directory / name
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        s = os.fstat(fd)
        _secure_file(path)
        p = path.lstat()
        if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid()
                or stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1
                or (s.st_dev, s.st_ino) != (p.st_dev, p.st_ino)):
            raise PermissionError("unsafe worker lock")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise WorkerBusy("publication worker already active") from None
        yield
    finally:
        os.close(fd)


def worker_lock(directory):
    return _lock_file(directory, LOCK_NAME)


def tick(directory, *, config_loader=None, clock=lambda: int(time.time())):
    """One bounded attempt while the caller holds worker_lock."""
    if config_loader is None:
        from social_cli import configuration
        config_loader = configuration
    cfg, adapter = config_loader(directory)
    if not cfg["enabled"]:
        return {"status": "disabled"}
    queue = Queue(directory, clock)
    try:
        return queue.run_one(adapter, owner=cfg["owner"],
                             monthly_cap_microusd=cfg["monthly_cap_microusd"],
                             reserve_per_attempt_microusd=cfg["reserve_per_attempt_microusd"])
    finally:
        queue.close()


def health(directory, status, clock):
    if status not in STATES:
        raise ValueError("invalid worker state")
    write_private_json(directory / HEALTH_NAME, {"version": 1, "status": status, "at": clock()})


def run(directory, interval, stop, *, config_loader=None, clock=lambda: int(time.time())):
    """Re-read private activation/cap every tick; no catch-up burst on restart.

    Only the trusted supervisor may run this function or the local run-once.
    An invalid profile or health write stops the process. A network-ambiguous
    attempt is journaled before the next tick, and later ticks cannot send until
    the owner has reconciled the receipt under the same lock.
    """
    _integer(interval, "poll interval", 10, 300)
    directory = Path(directory).absolute()
    with supervisor_lock(directory):
        while not stop.is_set():
            # The operator can reconcile under this lock between ticks.
            with worker_lock(directory):
                try:
                    status = tick(directory, config_loader=config_loader, clock=clock)["status"]
                    health(directory, status, clock)
                except Exception:
                    health(directory, "blocked", clock)
                    raise
            stop.wait(interval)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--interval-seconds", type=int, default=30)
    args = parser.parse_args()
    os.umask(0o077)
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())
    try:
        run(args.directory, args.interval_seconds, stop)
        return 0
    except Exception:
        print(json.dumps({"status": "blocked"}), file=sys.stderr)
        return 1


@contextmanager
def supervisor_lock(directory):
    # Reuse the exact lock validation. The separate file is never removed.
    with _lock_file(directory, "publication-supervisor.lock"):
        yield


if __name__ == "__main__":
    sys.exit(main())
