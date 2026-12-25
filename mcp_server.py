"""Tiny MCP-style stdio server: query / validate / propose. No-match abstains.

JSON-RPC robustness: malformed JSON, unknown methods/tools and bad
arguments return JSON-RPC error objects; the process never dies on a
single bad line. Paths are .capri-only regular files under the workspace
root (no FIFOs/devices/symlinks, so a path can never block or leak a
non-capri file); non-standard JSON constants (NaN/Infinity), duplicate
object keys and absurd nesting are parse errors, never echoed back.
"""
import json
import math
import os
import stat
import sys
from pathlib import Path

import capri_sdk as sdk

_KIND_ENUM = sorted(sdk.KINDS)
_PATH_SCHEMA = {"type": "string", "minLength": 1, "maxLength": 4096,
                "pattern": r"\.capri$",
                "description": "Workspace-relative .capri regular file"}
_TEXT_SCHEMA = {"type": "string", "maxLength": sdk.MAX_TEXT}
_ONE_SOURCE = {"oneOf": [{"required": ["path"]}, {"required": ["text"]}]}

TOOLS = [
    {"name": "capri_query",
     "description": "Query a .capri file by path (preferred; saves context) or inline text; "
                    "abstains unless a verified/reported record matches",
     "inputSchema": {"type": "object",
                     "properties": {"path": _PATH_SCHEMA,
                                    "text": _TEXT_SCHEMA,
                                    "q": {"type": "string", "minLength": 1,
                                          "maxLength": 10000}},
                     "required": ["q"], "additionalProperties": False,
                     **_ONE_SOURCE}},
    {"name": "capri_validate",
     "description": "Validate a .capri file by path or inline text",
     "inputSchema": {"type": "object",
                     "properties": {"path": _PATH_SCHEMA, "text": _TEXT_SCHEMA},
                     "required": [], "additionalProperties": False,
                     **_ONE_SOURCE}},
    {"name": "capri_propose",
     "description": "Propose a record (never writes); evidence is always unverified",
     "inputSchema": {"type": "object",
                     "properties": {"kind": {"type": "string", "enum": _KIND_ENUM},
                                    "body": {"type": "string", "minLength": 1,
                                             "maxLength": sdk.MAX_LINE}},
                     "required": ["kind", "body"],
                     "additionalProperties": False}},
]

# JSON-RPC 2.0 error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

SUPPORTED_PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
_ALLOWED_ARGS = {"capri_query": {"path", "text", "q"},
                 "capri_validate": {"path", "text"},
                 "capri_propose": {"kind", "body"}}


def _reject_constant(name):
    raise ValueError(f"non-standard JSON constant: {name}")


def _no_dup_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key: {k}")
        obj[k] = v
    return obj


def _loads(line):
    return json.loads(line, parse_constant=_reject_constant,
                      object_pairs_hook=_no_dup_keys)


def _dumps(obj):
    return json.dumps(obj, ensure_ascii=False, allow_nan=False)


def _load(a):
    """Exactly one of path (.capri regular file, workspace-scoped) / text."""
    has_path, has_text = "path" in a, "text" in a
    if has_path == has_text:
        raise ValueError("exactly one of path or text required")
    if has_text:
        if not isinstance(a["text"], str):
            raise ValueError("text must be a string")
        if len(a["text"]) > sdk.MAX_TEXT:
            raise ValueError("text too large")
        return a["text"]
    path = a["path"]
    if not isinstance(path, str) or not path or len(path) > 4096:
        raise ValueError("path must be a non-empty string")
    if not path.lower().endswith(".capri"):
        raise ValueError("path must be a .capri file")
    root = Path(os.environ.get("CAPRI_MCP_ROOT", os.getcwd())).resolve()
    target = Path(path).resolve() if Path(path).is_absolute() \
        else (root / path).resolve()
    if root not in target.parents:
        raise ValueError("path outside workspace root")
    # O_NOFOLLOW + O_NONBLOCK + fstat: only a regular file is ever read,
    # so a FIFO/device/socket can neither block the server nor be drained,
    # and a symlink cannot redirect the read after the root check.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | \
        getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(target, flags)
    except OSError:
        raise ValueError("cannot read path") from None  # no fs detail leak
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("path is not a regular file")
        if st.st_size > sdk.MAX_TEXT:
            raise ValueError("file too large")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > sdk.MAX_TEXT:
                raise ValueError("file too large")
            chunks.append(chunk)
    except OSError:
        raise ValueError("cannot read path") from None
    finally:
        os.close(fd)
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("file is not valid UTF-8") from None


def call(name, a):
    if name not in _ALLOWED_ARGS:
        raise ValueError(f"unknown tool: {name}")
    if not isinstance(a, dict):
        raise ValueError("arguments must be an object")
    extra = set(a) - _ALLOWED_ARGS[name]
    if extra:
        raise ValueError(f"unknown argument(s): {', '.join(sorted(extra))}")
    if name == "capri_query":
        if not isinstance(a.get("q"), str) or not a["q"].strip():
            raise ValueError("q must be a non-empty string")
        if len(a["q"]) > 10000:
            raise ValueError("q too large")
        hits = sdk.query(sdk.parse(_load(a)), a["q"])
        # Waived/inferred/unverified-only hits are not verified rules:
        # abstain (but still show the hits, labelled with their evidence,
        # so the caller can see why). Missing ev counts as unverified.
        verified = [r for r in hits if r.get("ev") in ("verified", "reported")]
        fmt = lambda r: {"id": r["id"], "kind": r["kind"], "body": r["body"],
                         "ev": r.get("ev") or "unverified"}
        return {"abstain": not verified, "no_verified_rules": not verified,
                "status": "OK" if verified else
                          ("NO_VERIFIED_RULES" if hits else "NO_MATCH"),
                "hits": [fmt(r) for r in verified],
                "unverified_hits": [fmt(r) for r in hits if r not in verified]}
    if name == "capri_validate":
        return {"errors": sdk.validate(_load(a))}
    # capri_propose
    if not isinstance(a.get("body"), str) or not isinstance(a.get("kind"), str):
        raise ValueError("kind and body must be strings")
    body = " ".join(a["body"].split())
    kind = a["kind"]
    if kind not in sdk.KINDS:
        raise ValueError(f"bad kind: {kind}")
    if not body:
        raise ValueError("body must be non-empty")
    proposal = f"@new {kind} ev=unverified {sdk._escape_body(body)}"
    if len(proposal) > sdk.MAX_LINE:
        raise ValueError("proposal exceeds MAX_LINE")
    return {"proposal": proposal, "written": False}


def _error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id,
            "error": {"code": code, "message": message}}


def _valid_id(req_id):
    if req_id is None or isinstance(req_id, str):
        return True
    if isinstance(req_id, bool):
        return False
    if isinstance(req_id, int):
        return abs(req_id) <= 2 ** 53
    if isinstance(req_id, float):  # integral + finite only; NaN never echoes
        return math.isfinite(req_id) and req_id.is_integer() \
            and abs(req_id) <= 2 ** 53
    return False


def _params(req):
    params = req.get("params", {})
    if not isinstance(params, dict):
        raise ValueError("params must be an object")
    return params


def handle(line):
    """One input line -> one response dict (or None for notifications)."""
    try:
        req = _loads(line)
    except RecursionError:
        return _error(None, PARSE_ERROR, "JSON nested too deeply")
    except (ValueError, TypeError) as e:
        return _error(None, PARSE_ERROR, f"parse error: {e}")
    if not isinstance(req, dict):
        return _error(None, INVALID_REQUEST, "request must be an object")
    method = req.get("method")
    if "id" not in req:  # JSON-RPC notification: never respond
        if isinstance(method, str):
            return None
        return _error(None, INVALID_REQUEST, "method must be a string")
    req_id = req.get("id")
    if not _valid_id(req_id):
        return _error(None, INVALID_REQUEST,
                      "id must be a string, finite integral number, or null")
    if req.get("jsonrpc") not in (None, "2.0"):
        return _error(req_id, INVALID_REQUEST, "jsonrpc must be 2.0")
    if not isinstance(method, str):
        return _error(req_id, INVALID_REQUEST, "method must be a string")
    try:
        if method == "tools/list":
            _params(req)
            out = {"tools": TOOLS}
        elif method == "tools/call":
            params = _params(req)
            name = params.get("name")
            if not isinstance(name, str) or name not in _ALLOWED_ARGS:
                return _error(req_id, METHOD_NOT_FOUND,
                              f"unknown tool: {name!r}"[:200])
            arguments = params.get("arguments", {})
            if not isinstance(arguments, dict):
                return _error(req_id, INVALID_PARAMS,
                              "arguments must be an object")
            result = call(name, arguments)
            out = {"content": [{"type": "text", "text": _dumps(result)}],
                   "structuredContent": result, "isError": False}
        elif method == "ping":
            _params(req)
            out = {}
        elif method == "initialize":
            params = _params(req)
            pv = params.get("protocolVersion", SUPPORTED_PROTOCOLS[0])
            if not isinstance(pv, str):
                return _error(req_id, INVALID_PARAMS,
                              "protocolVersion must be a string")
            for key in ("capabilities", "clientInfo"):
                if key in params and not isinstance(params[key], dict):
                    return _error(req_id, INVALID_PARAMS,
                                  f"{key} must be an object")
            ci = params.get("clientInfo") or {}
            for key in ("name", "version"):
                if key in ci and not isinstance(ci[key], str):
                    return _error(req_id, INVALID_PARAMS,
                                  f"clientInfo.{key} must be a string")
            # Negotiate: echo a supported version, else offer our newest
            # (never echo an arbitrary/unknown version back as agreed).
            agreed = pv if pv in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
            out = {"protocolVersion": agreed,
                   "capabilities": {"tools": {"listChanged": False}},
                   "serverInfo": {"name": "capri", "version": "0.1.1"}}
        else:
            return _error(req_id, METHOD_NOT_FOUND,
                          f"unknown method: {method}"[:200])
    except KeyError as e:
        return _error(req_id, INVALID_PARAMS, f"missing argument: {e}")
    except (ValueError, TypeError) as e:
        return _error(req_id, INVALID_PARAMS, str(e))
    except RecursionError:
        return _error(req_id, INVALID_PARAMS, "arguments nested too deeply")
    except Exception:  # server must survive; never leak internals/paths
        return _error(req_id, INTERNAL_ERROR, "internal error")
    return {"jsonrpc": "2.0", "id": req_id, "result": out}


def selftest():
    assert call("capri_query",
                {"text": "@1 f Alpha beta gamma\n", "q": "zzzqqq"})["abstain"]
    assert not call("capri_query",
                    {"text": "@1 f ev=verified Alpha beta gamma\n",
                     "q": "alpha"})["abstain"]
    # unverified-only hit abstains, hit still shown with its evidence
    r = call("capri_query", {"text": "@1 f Alpha beta gamma\n", "q": "alpha"})
    assert r["abstain"] and r["status"] == "NO_VERIFIED_RULES"
    assert r["unverified_hits"][0]["ev"] == "unverified" and r["hits"] == []
    assert call("capri_propose", {"kind": "f", "body": "x\ny"})["written"] is False
    r = handle("{not json")
    assert r["error"]["code"] == PARSE_ERROR and r["id"] is None
    r = handle('{"jsonrpc":"2.0","id":NaN,"method":"ping"}')
    assert r["error"]["code"] == PARSE_ERROR
    r = handle('{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}')
    assert r["error"]["code"] == PARSE_ERROR
    r = handle(json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                           "params": {"name": "nope", "arguments": {}}}))
    assert r["error"]["code"] == METHOD_NOT_FOUND and r["id"] == 7
    assert handle(json.dumps({"id": 1, "method": "bogus"}))["error"]["code"] == METHOD_NOT_FOUND
    r = handle(json.dumps({"id": 2, "method": "tools/call",
                           "params": {"name": "capri_query", "arguments": {}}}))
    assert r["error"]["code"] == INVALID_PARAMS and r["id"] == 2
    assert handle("[1,2]")["error"]["code"] == INVALID_REQUEST
    r = handle(json.dumps({"id": 3, "method": "tools/list"}))
    assert len(r["result"]["tools"]) == 3
    assert handle(json.dumps({"jsonrpc": "2.0",
                              "method": "notifications/initialized"})) is None
    assert handle(json.dumps({"id": 4, "method": "capri_query",
                              "params": {}}))["error"]["code"] == METHOD_NOT_FOUND
    r = handle(json.dumps({"id": 5, "method": "tools/call",
                           "params": {"name": "capri_propose",
                                      "arguments": {"kind": "x", "body": "hi"}}}))
    assert r["error"]["code"] == INVALID_PARAMS
    r = handle(json.dumps({"id": 6, "method": "initialize", "params": []}))
    assert r["error"]["code"] == INVALID_PARAMS
    print("mcp selftest PASS")


def main():
    if "--selftest" in sys.argv:
        selftest()
        return
    while True:
        try:
            raw = sys.stdin.buffer.readline(sdk.MAX_TEXT + 2)
        except (OSError, ValueError):
            return
        if not raw:
            return
        if len(raw) > sdk.MAX_TEXT and not raw.endswith(b"\n"):
            # oversize line: drain to newline, answer parse error, stay alive
            while raw and not raw.endswith(b"\n"):
                raw = sys.stdin.buffer.readline(sdk.MAX_TEXT + 2)
            resp = _error(None, PARSE_ERROR, "line too large")
        else:
            try:
                line = raw.decode("utf-8")
            except UnicodeDecodeError:
                resp = _error(None, PARSE_ERROR, "line is not valid UTF-8")
            else:
                if not line.strip():
                    continue
                resp = handle(line)
        if resp is not None:
            try:
                print(_dumps(resp), flush=True)
            except (BrokenPipeError, OSError):
                return


if __name__ == "__main__":
    main()
