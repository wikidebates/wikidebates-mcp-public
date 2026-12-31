"""Private local gateway for MCP drafts, receipts and cancellation only.

This broker never authorizes or publishes. Separate operator approval and
scheduler remain indispensable. Linux peer credentials bind the local caller.
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
import re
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


def serve_listener(listener, directory, caller_uid):
    while True:
        connection, _ = listener.accept()
        with connection:
            try:
                handle(connection, directory, caller_uid)
            except Exception:
                # No raw content or errors in logs.
                pass


def serve(directory):
    """Explicit local synthetic mode; the real PHP transport will not use it."""
    directory = Path(directory).absolute()
    _secure_directory(directory)
    path = directory / SOCKET_NAME
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        inode = path.lstat()
        try:
            path.chmod(0o600)
            listener.listen(8)
            serve_listener(listener, directory, os.getuid())
        finally:
            current = path.lstat() if os.path.lexists(path) else None
            if (current and stat.S_ISSOCK(current.st_mode)
                    and (current.st_dev, current.st_ino) == (inode.st_dev, inode.st_ino)):
                path.unlink()


def socket_metadata_matches(parent, node, gateway_uid, client_gid):
    return (stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0
            and parent.st_gid == client_gid and stat.S_IMODE(parent.st_mode) == 0o750
            and stat.S_ISSOCK(node.st_mode) and node.st_uid == gateway_uid
            and node.st_gid == client_gid and stat.S_IMODE(node.st_mode) == 0o660
            and node.st_nlink == 1)


def validate_socket_directory(value):
    raw = str(value)
    if (not re.fullmatch(r"/run/[A-Za-z0-9][A-Za-z0-9_-]{0,62}", raw) or "//" in raw or raw.endswith("/")
            or any(part in (".", "..") for part in raw.split("/"))
            or len((raw + "/" + SOCKET_NAME).encode()) > 107):
        raise ValueError("unsafe socket directory")
    return Path(raw)


def validate_activation(directory, client_uid, client_gid, env, uid, pid):
    directory = validate_socket_directory(directory)
    if (type(client_uid) is not int or not 0 < client_uid < 2**32-1 or client_uid == uid
            or type(client_gid) is not int or not 0 < client_gid < 2**32-1 or uid <= 0
            or env.get("LISTEN_PID") != str(pid) or env.get("LISTEN_FDS") != "1"
            or env.get("LISTEN_FDNAMES") != "social"):
        raise PermissionError("untrusted socket activation")
    return directory


def serve_activated(directory, socket_directory, client_uid, client_gid):
    """Systemd owns the pathname. The dedicated social UID cannot be the MCP peer."""
    directory = Path(directory).absolute()
    _secure_directory(directory)
    uid = os.getuid()
    if uid != os.geteuid():
        raise PermissionError("unsafe gateway identity")
    parent = validate_activation(socket_directory, client_uid, client_gid, os.environ, uid, os.getpid())
    path = parent / SOCKET_NAME
    if parent.resolve() != parent or not socket_metadata_matches(parent.lstat(), path.lstat(), uid, client_gid):
        raise PermissionError("unsafe activated socket")
    with socket.socket(fileno=3) as listener:
        if (listener.family != socket.AF_UNIX or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
                or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
                or listener.getsockname() != str(path)):
            raise PermissionError("unexpected activated descriptor")
        serve_listener(listener, directory, client_uid)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--local-test", action="store_true")
    mode.add_argument("--socket-activation", action="store_true")
    parser.add_argument("--socket-directory")
    parser.add_argument("--client-uid", type=int)
    parser.add_argument("--client-gid", type=int)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.socket_activation:
            serve_activated(args.directory, args.socket_directory, args.client_uid, args.client_gid)
        elif any(value is not None for value in (args.socket_directory, args.client_uid, args.client_gid)):
            raise ValueError("unexpected local test parameters")
        else:
            serve(args.directory)
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception:
        print('{"status":"unavailable"}', file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
