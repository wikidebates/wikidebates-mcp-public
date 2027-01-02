"""Owner-only CLI development entry point. Not exposed as a web/MCP tool."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
from zoneinfo import ZoneInfo

from social_publication import Queue, _secure_directory, _check, HEX64, _integer
from social_x import XAdapter, REMOTE_ID
from social_private import read_private
from social_x_oauth import Config as OAuthConfig, Store as OAuthStore
from social_worker import worker_lock, supervisor_lock, tick


def configuration(directory):
    config = json.loads(read_private(directory / "social.local.json"))
    fields = {"version", "owner", "account", "x_user_id", "enabled",
              "monthly_cap_microusd", "reserve_per_attempt_microusd"}
    if not isinstance(config, dict) or type(config.get("version")) is not int or config["version"] not in (1, 2):
        raise ValueError("invalid private profile")
    if config["version"] == 2:
        fields |= {"image"}
    if set(config) != fields:
        raise ValueError("invalid private profile")
    media = config.get("image")
    if config["version"] == 2:
        if (not isinstance(media, dict) or set(media) != {"enabled", "reserve_microusd", "cost_reviewed_until"}
                or type(media["enabled"]) is not bool):
            raise ValueError("invalid image profile")
        _integer(media["reserve_microusd"], "image reserve", 210000, 10**9)
        _integer(media["cost_reviewed_until"], "cost review expiry", 0, 2**40)
    _check(config["owner"], HEX64, "owner")
    if type(config["enabled"]) is not bool:
        raise ValueError("invalid activation")
    _integer(config["monthly_cap_microusd"], "cap", 0, 10**12)
    # No cheap-post guess: reserve at least 0.21 USD for each X post attempt
    # (including the identity check at the documented reference prices).
    _integer(config["reserve_per_attempt_microusd"], "reservation", 210000, 10**9)
    media_directory = directory
    media_mode = os.environ.get("WIKIDEBATES_MEDIA_CREDENTIALS")
    if media_mode is not None:
        if media_mode != "web":
            raise ValueError("unrecognized media credential mode")
        from social_x_enrollment import CREDENTIALS
        media_directory = CREDENTIALS
    adapter = XAdapter(config["account"], config["x_user_id"],
                       lambda: OAuthStore(directory, OAuthConfig.load(directory)).token_for(config["x_user_id"]),
                       image_profile=(media | {"enabled": media["enabled"] and config["enabled"]}) if media else None,
                       image_token_source=(lambda: OAuthStore(media_directory, OAuthConfig.load(media_directory, media=True)).token_for(config["x_user_id"])) if media else None)
    return config, adapter


def batch_ids():
    # 50 IDs of 32 characters fit comfortably in this bound.
    raw = sys.stdin.read(4097)
    if len(raw) > 4096:
        raise ValueError("batch too large")
    return json.loads(raw)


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
    review = sub.add_parser("review-batch")
    review.add_argument("--ids-stdin", action="store_true", required=True)
    review.add_argument("--timezone", default="UTC", help="IANA display time zone")
    bulk = sub.add_parser("approve-batch")
    bulk.add_argument("digest")
    bulk.add_argument("--ids-stdin", action="store_true", required=True)
    bulk.add_argument("--owner-confirmed", action="store_true", required=True)
    rec = sub.add_parser("reconcile")
    rec.add_argument("id")
    rec.add_argument("digest")
    rec.add_argument("--owner-confirmed", action="store_true", required=True)
    decision = rec.add_mutually_exclusive_group(required=True)
    decision.add_argument("--published-id")
    decision.add_argument("--confirmed-absent", action="store_true")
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
        if args.action == "run-once":
            with supervisor_lock(directory), worker_lock(directory):
                print(json.dumps(tick(directory)))
            return 0
        cfg, adapter = configuration(directory)
        queue = Queue(directory)
        owner = cfg["owner"]
        if args.action == "draft":
            result = queue.create(owner, args.id, adapter, sys.stdin.read(2049), args.due_at)
        elif args.action == "approve":
            result = queue.approve(owner, args.id, args.digest)
        elif args.action == "review-batch":
            zone = ZoneInfo(args.timezone)
            result = queue.review_batch(owner, adapter, batch_ids())
            for item in result["items"]:
                instant = datetime.fromtimestamp(item["due_at"], timezone.utc)
                item["due_at_utc"] = instant.isoformat()
                item["due_at_local"] = instant.astimezone(zone).isoformat()
            result["display_timezone"] = args.timezone
            result["estimated_max_reservation_microusd"] = len(result["items"]) * cfg["reserve_per_attempt_microusd"]
        elif args.action == "approve-batch":
            result = queue.approve_batch(owner, adapter, batch_ids(), args.digest)
        elif args.action == "reconcile":
            if args.published_id is not None:
                _check(args.published_id, REMOTE_ID, "X receipt")
            with worker_lock(directory):
                # Re-read identity under the same lock as publication attempts.
                cfg, adapter = configuration(directory)
                result = queue.reconcile(cfg["owner"], adapter, args.id, args.digest, args.published_id)
        elif args.action == "status":
            result = queue.status(owner, args.id)
        elif args.action == "cancel":
            result = queue.cancel(owner, args.id)
        elif args.action == "list":
            result = queue.list(owner)
        else:
            raise ValueError("unsupported operation")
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

