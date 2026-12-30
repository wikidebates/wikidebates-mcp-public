"""Owner-only CLI development entry point. Not exposed as a web/MCP tool."""
import argparse
import json
import os
from pathlib import Path
import stat
import sys

from social_publication import Queue, _secure_directory, _secure_file, _check, HEX64, _integer
from social_x import XAdapter


def read_private(path: Path, limit=16384):
    _secure_file(path)
    # Open only the fixed local profile or token file; never follow a link.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
        s = os.fstat(f.fileno())
        if (s.st_uid != os.getuid() or not stat.S_ISREG(s.st_mode)
                or stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1
                or s.st_size > limit):
            raise PermissionError("unsafe private file")
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError("private file too large")
    return data


def configuration(directory):
    config = json.loads(read_private(directory / "social.local.json"))
    fields = {"version", "owner", "account", "x_user_id", "enabled",
              "monthly_cap_microusd", "reserve_per_attempt_microusd"}
    if not isinstance(config, dict) or set(config) != fields or type(config["version"]) is not int or config["version"] != 1:
        raise ValueError("invalid private profile")
    _check(config["owner"], HEX64, "owner")
    if type(config["enabled"]) is not bool:
        raise ValueError("invalid activation")
    _integer(config["monthly_cap_microusd"], "cap", 0, 10**12)
    # No cheap-post guess: reserve at least 0.21 USD for each X post attempt
    # (including the identity check at the documented reference prices).
    _integer(config["reserve_per_attempt_microusd"], "reservation", 210000, 10**9)
    adapter = XAdapter(config["account"], config["x_user_id"],
                       lambda: read_private(directory / "x-access-token", 4096).decode("ascii").strip())
    return config, adapter


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True, help="trusted private operator directory")
    sub = parser.add_subparsers(dest="action", required=True)
    draft = sub.add_parser("draft")
    draft.add_argument("id")
    draft.add_argument("due_at", type=int, help="UTC Unix epoch seconds")
    draft.add_argument("--text-stdin", action="store_true", required=True)
    approve = sub.add_parser("approve")
    approve.add_argument("id")
    approve.add_argument("digest")
    approve.add_argument("--owner-confirmed", action="store_true", required=True)
    for name in ("status", "cancel"):
        sub.add_parser(name).add_argument("id")
    sub.add_parser("list")
    sub.add_parser("run-once")
    args = parser.parse_args()
    # Restrict new files before SQLite opens its journals. No public defaults.
    os.umask(0o077)
    directory = args.directory.absolute()
    queue = None
    try:
        _secure_directory(directory)
        cfg, adapter = configuration(directory)
        queue = Queue(directory)
        owner = cfg["owner"]
        if args.action == "draft":
            result = queue.create(owner, args.id, adapter, sys.stdin.read(2049), args.due_at)
        elif args.action == "approve":
            result = queue.approve(owner, args.id, args.digest)
        elif args.action == "status":
            result = queue.status(owner, args.id)
        elif args.action == "cancel":
            result = queue.cancel(owner, args.id)
        elif args.action == "list":
            result = queue.list(owner)
        elif not cfg["enabled"]:
            result = {"status": "disabled"}
        else:
            result = queue.run_one(adapter, monthly_cap_microusd=cfg["monthly_cap_microusd"],
                                   reserve_per_attempt_microusd=cfg["reserve_per_attempt_microusd"])
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except Exception:
        # Never log private paths, content, token values, or provider responses.
        print('{"status":"blocked","reason":"invalid_or_unavailable_local_state"}', file=sys.stderr)
        return 1
    finally:
        if queue is not None:
            queue.close()


if __name__ == "__main__":
    sys.exit(main())
