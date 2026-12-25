"""Tiny MCP-style stdio server: query / validate / propose. No-match abstains.

JSON-RPC robustness: malformed JSON, unknown methods/tools and bad
arguments return JSON-RPC error objects; the process never dies on a
single bad line.
"""
import json
import os
import sys
from pathlib import Path

import capri_sdk as sdk

TOOLS = [
    {"name": "capri_query",
     "description": "Query a .capri file by path (preferred; saves context) or inline text; abstains on no match",
     "inputSchema": {"type": "object",
                     "properties": {"path": {"type": "string"},
                                    "text": {"type": "string"},
                                    "q": {"type": "string"}},
                     "required": ["q"]}},
    {"name": "capri_validate",
     "description": "Validate a .capri file by path or inline text",
     "inputSchema": {"type": "object",
                     "properties": {"path": {"type": "string"},
                                    "text": {"type": "string"}},
                     "required": []}},
    {"name": "capri_propose",
     "description": "Propose a record (never writes)",
     "inputSchema": {"type": "object",
                     "properties": {"kind": {"type": "string"},
                                    "body": {"type": "string"}},
                     "required": ["kind", "body"]}},
]

# JSON-RPC 2.0 error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


def _load(a):
    """path (workspace-scoped) preferred over inline text."""
    if a.get("path"):
        root = Path(os.environ.get("CAPRI_MCP_ROOT", os.getcwd())).resolve()
        target = (root / a["path"]).resolve() if not Path(a["path"]).is_absolute() else Path(a["path"]).resolve()
        if root not in target.parents and target != root:
            raise ValueError("path outside workspace root")
        try:
            if target.stat().st_size > sdk.MAX_TEXT:
                raise ValueError("file too large")
            return target.read_text(encoding="utf-8")
        except OSError:
            raise ValueError("cannot read path") from None  # no fs detail leak
    if a.get("text") is not None:
        if not isinstance(a["text"], str): raise ValueError("text must be a string")
        if len(a["text"]) > sdk.MAX_TEXT: raise ValueError("text too large")
        return a["text"]
    raise ValueError("path or text required")


def call(name, a):
    if not isinstance(a, dict):
        raise ValueError("arguments must be an object")
    if name == "capri_query":
        if not isinstance(a.get("q"), str): raise ValueError("q must be a string")
        hits = sdk.query(sdk.parse(_load(a)), a["q"])
        # Waived/inferred-only hits are not verified rules.
        verified = [r for r in hits if r.get("ev") in ("verified", "reported")]
        return {"abstain": not hits,
                "status": "OK" if verified else "NO_VERIFIED_RULES",
                "hits": [{"id": r["id"], "kind": r["kind"], "body": r["body"]} for r in hits]}
    if name == "capri_validate":
        return {"errors": sdk.validate(_load(a))}
    if name == "capri_propose":
        if not isinstance(a.get("body"), str) or not isinstance(a.get("kind"), str):
            raise ValueError("kind and body must be strings")
        body = " ".join(a["body"].split())
        kind = a["kind"]
        if kind not in sdk.KINDS: raise ValueError(f"bad kind: {kind}")
        if not body: raise ValueError("body must be non-empty")
        proposal = f"@new {kind} ev=unverified {sdk._escape_body(body)}"
        if len(proposal) > sdk.MAX_LINE: raise ValueError("proposal exceeds MAX_LINE")
        return {"proposal": proposal, "written": False}
    raise ValueError(f"unknown tool: {name}")


def _error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id,
            "error": {"code": code, "message": message}}


def handle(line):
    """One input line -> one response dict. Never raises."""
    try:
        req = json.loads(line)
    except (ValueError, TypeError) as e:
        return _error(None, PARSE_ERROR, f"parse error: {e}")
    if not isinstance(req, dict):
        return _error(None, INVALID_REQUEST, "request must be an object")
    req_id = req.get("id")
    if isinstance(req_id, (dict, list, bool)):
        return _error(None, INVALID_REQUEST, "id must be string, number, or null")
    if req.get("jsonrpc") not in (None, "2.0"):
        return _error(req_id, INVALID_REQUEST, "jsonrpc must be 2.0")
    method = req.get("method")
    if not isinstance(method, str):
        return _error(req_id, INVALID_REQUEST, "method must be a string")
    if "id" not in req:  # JSON-RPC notification: never respond
        return None
    try:
        if method == "tools/list":
            out = {"tools": TOOLS}
        elif method == "tools/call":
            params = req.get("params") or {}
            if not isinstance(params, dict):
                return _error(req_id, INVALID_PARAMS, "params must be an object")
            name = params.get("name")
            if name not in {t["name"] for t in TOOLS}:
                return _error(req_id, METHOD_NOT_FOUND,
                              f"unknown tool: {name}")
            result = call(name, params.get("arguments", {}))
            out = {"content": [{"type": "text",
                                 "text": json.dumps(result, ensure_ascii=False)}],
                   "structuredContent": result, "isError": False}
        elif method == "ping":
            out = {}
        elif method == "initialize":
            pv = (req.get("params") or {}).get("protocolVersion", "2024-11-05")
            out = {"protocolVersion": pv, "capabilities": {"tools": {}},
                   "serverInfo": {"name": "capri", "version": "0.1.1"}}
        else:
            return _error(req_id, METHOD_NOT_FOUND,
                          f"unknown method: {method}")
    except KeyError as e:
        return _error(req_id, INVALID_PARAMS, f"missing argument: {e}")
    except (ValueError, TypeError) as e:
        return _error(req_id, INVALID_PARAMS, str(e))
    except Exception:  # server must survive; never leak internals/paths
        return _error(req_id, INTERNAL_ERROR, "internal error")
    return {"jsonrpc": "2.0", "id": req_id, "result": out}


def selftest():
    assert call("capri_query",
                {"text": "@1 f Alpha beta gamma\n", "q": "zzzqqq"})["abstain"]
    assert not call("capri_query",
                    {"text": "@1 f Alpha beta gamma\n", "q": "alpha"})["abstain"]
    assert call("capri_propose", {"kind": "f", "body": "x\ny"})["written"] is False
    # malformed JSON -> parse error object, not a crash
    r = handle("{not json")
    assert r["error"]["code"] == PARSE_ERROR and r["id"] is None
    # unknown tool -> method-not-found, id preserved
    r = handle(json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                           "params": {"name": "nope", "arguments": {}}}))
    assert r["error"]["code"] == METHOD_NOT_FOUND and r["id"] == 7
    # unknown method / missing args / non-object request
    assert handle(json.dumps({"id": 1, "method": "bogus"}))["error"]["code"] == METHOD_NOT_FOUND
    r = handle(json.dumps({"id": 2, "method": "tools/call",
                           "params": {"name": "capri_query", "arguments": {}}}))
    assert r["error"]["code"] == INVALID_PARAMS and r["id"] == 2
    assert handle("[1,2]")["error"]["code"] == INVALID_REQUEST
    # valid request still works after errors
    r = handle(json.dumps({"id": 3, "method": "tools/list"}))
    assert len(r["result"]["tools"]) == 3
    assert handle(json.dumps({"jsonrpc":"2.0","method":"notifications/initialized"})) is None
    assert handle(json.dumps({"id":4,"method":"capri_query","params":{}}))["error"]["code"] == METHOD_NOT_FOUND
    r = handle(json.dumps({"id":5,"method":"tools/call","params":{"name":"capri_propose","arguments":{"kind":"x","body":"hi"}}}))
    assert r["error"]["code"] == INVALID_PARAMS
    print("mcp selftest PASS")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
        raise SystemExit
    while True:
        raw = sys.stdin.buffer.readline(sdk.MAX_TEXT + 2)
        if not raw: break
        if len(raw) > sdk.MAX_TEXT and not raw.endswith(b"\n"):
            # oversize line: drain to newline, answer parse error, stay alive
            while raw and not raw.endswith(b"\n"):
                raw = sys.stdin.buffer.readline(sdk.MAX_TEXT + 2)
            print(json.dumps(_error(None, PARSE_ERROR, "line too large")), flush=True)
            continue
        line = raw.decode("utf-8", "replace")
        if not line.strip():
            continue
        resp = handle(line)
        if resp is not None: print(json.dumps(resp), flush=True)
