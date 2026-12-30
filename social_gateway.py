"""Private local gateway for MCP drafts, receipts and cancellation only.

This broker never authorizes or publishes. Separate operator approval and
scheduler remain indispensable. Linux peer credentials bind the local caller.
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
from pathlib import Path
import socket
import stat
import struct
import sys

from social_cli import configuration
from social_review import request_link, configured_browser_review
from social_publication import Queue, _secure_directory, _check, HEX64, _integer

MAX_REQUEST = 8192
MAX_RESPONSE = 32768
SOCKET_NAME = "social.sock"
OPERATIONS = {
    "discover": set(),
    "draft": {"id", "platform", "account", "body", "due_at"},
    "status": {"id"},
    "list": {"limit", "offset"},
    "cancel": {"id"},
    "request_review": {"id", "ids"},
}


def dispatch(directory, request):
    """Fixed protocol. No user-controlled path, command, credential or approval."""
    queue = None
    try:
        if not isinstance(request, dict) or set(request) != {"version", "operation", "owner", "parameters"}:
            return {"status": "invalid_request"}
        operation = request["operation"]
        params = request["parameters"]
        if (type(request["version"]) is not int or request["version"] != 1
                or not isinstance(operation, str) or operation not in OPERATIONS
                or not isinstance(params, dict) or set(params) != OPERATIONS[operation]):
            return {"status": "invalid_request"}
        _check(request["owner"], HEX64, "owner")
        cfg, adapter = configuration(directory)
        if not hmac.compare_digest(cfg["owner"], request["owner"]):
            return {"status": "not_authorized"}
        if operation == "discover":
            approval = "independent_local"
            try:
                configured_browser_review(directory)
                approval = "independent_browser"
            except (ValueError, KeyError, PermissionError, FileNotFoundError, ImportError):
                pass
            return {"status": "ok", "platform": adapter.platform, "account": adapter.account,
                    "publication_enabled": cfg["enabled"], "approval": approval}
        if operation == "draft" and (params["platform"] != adapter.platform or params["account"] != adapter.account):
            return {"status": "invalid_request"}
        if operation == "list":
            _integer(params["limit"], "limit", 1, 10)
            _integer(params["offset"], "offset", 0, 1000000)
        queue = Queue(directory)
        owner = cfg["owner"]
        if operation == "request_review":
            return {"status": "ok", "review": request_link(directory, cfg, adapter, queue, params["id"], params["ids"])}
        if operation == "draft":
            item = queue.create(owner, params["id"], adapter, params["body"], params["due_at"])
        elif operation == "status":
            item = queue.status(owner, params["id"])
        elif operation == "cancel":
            item = queue.cancel(owner, params["id"])
        else:
            return {"status": "ok", "items": queue.list(owner, params["limit"], params["offset"])}
        return {"status": "ok", "item": item}
    except (ValueError, KeyError, LookupError, TypeError):
        return {"status": "invalid_or_unavailable_publication"}
    except Exception:
        return {"status": "unavailable"}
    finally:
        if queue is not None:
            queue.close()


def _unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def handle(connection, directory, caller_uid):
    if not hasattr(socket, "SO_PEERCRED"):
        raise RuntimeError("peer credentials unavailable")
    credential = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    if struct.unpack("3i", credential)[1] != caller_uid:
        return
    connection.settimeout(3)
    with connection.makefile("rb") as stream:
        raw = stream.readline(MAX_REQUEST + 1)
    if not raw.endswith(b"\n") or len(raw) > MAX_REQUEST:
        result = {"status": "invalid_request"}
    else:
        try:
            request = json.loads(raw, object_pairs_hook=_unique_pairs)
            result = dispatch(directory, request)
        except (ValueError, UnicodeError, RecursionError):
            result = {"status": "invalid_request"}
    wire = json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode() + b"\n"
    if len(wire) > MAX_RESPONSE:
        wire = b'{"status":"unavailable"}\n'
    connection.sendall(wire)


def serve(directory):
    directory = Path(directory).absolute()
    _secure_directory(directory)
    path = directory / SOCKET_NAME
    # Never remove an unknown socket. Operator reconciles stale sockets.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        inode = path.lstat()
        try:
            path.chmod(0o600)
            listener.listen(8)
            while True:
                connection, _ = listener.accept()
                with connection:
                    try:
                        handle(connection, directory, os.getuid())
                    except Exception:
                        # No raw content or errors in logs.
                        pass
        finally:
            current = path.lstat() if os.path.lexists(path) else None
            if (current and stat.S_ISSOCK(current.st_mode)
                    and (current.st_dev, current.st_ino) == (inode.st_dev, inode.st_ino)):
                path.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        serve(args.directory)
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception:
        print('{"status":"unavailable"}', file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
