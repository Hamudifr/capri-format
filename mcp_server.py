"""Tiny MCP-style stdio server: query / validate / propose. No-match abstains.

JSON-RPC robustness: malformed JSON, unknown methods/tools and bad
arguments return JSON-RPC error objects; the process never dies on a
single bad line.
"""
import json
import sys

import capri_sdk as sdk

TOOLS = [
    {"name": "capri_query",
     "description": "Query .capri text; abstains on no match",
     "inputSchema": {"type": "object",
                     "properties": {"text": {"type": "string"},
                                    "q": {"type": "string"}},
                     "required": ["text", "q"]}},
    {"name": "capri_validate",
     "description": "Validate .capri text",
     "inputSchema": {"type": "object",
                     "properties": {"text": {"type": "string"}},
                     "required": ["text"]}},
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


def call(name, a):
    if not isinstance(a, dict):
        raise ValueError("arguments must be an object")
    if name == "capri_query":
        hits = sdk.query(sdk.parse(a["text"]), a["q"])
        return {"abstain": not hits,
                "hits": [{"id": r["id"], "body": r["body"]} for r in hits]}
    if name == "capri_validate":
        return {"errors": sdk.validate(a["text"])}
    if name == "capri_propose":
        body = " ".join(str(a["body"]).split())
        kind = str(a["kind"])
        if kind not in sdk.KINDS: raise ValueError(f"bad kind: {kind}")
        if not body: raise ValueError("body must be non-empty")
        return {"proposal": f"@new {kind} ev=unverified {body}",
                "written": False}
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
    method = req.get("method")
    if "id" not in req:  # JSON-RPC notification: never respond
        return None
    try:
        if method == "tools/list":
            out = {"tools": TOOLS}
        elif method == "tools/call":
            params = req.get("params") or {}
            name = params.get("name")
            if name not in {t["name"] for t in TOOLS}:
                return _error(req_id, METHOD_NOT_FOUND,
                              f"unknown tool: {name}")
            out = call(name, params.get("arguments", {}))
        elif method == "ping":
            out = {}
        elif method == "initialize":
            out = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                   "serverInfo": {"name": "capri", "version": "0.1.0"}}
        else:
            return _error(req_id, METHOD_NOT_FOUND,
                          f"unknown method: {method}")
    except KeyError as e:
        return _error(req_id, INVALID_PARAMS, f"missing argument: {e}")
    except (ValueError, TypeError) as e:
        return _error(req_id, INVALID_PARAMS, str(e))
    except Exception as e:  # server must survive any single request
        return _error(req_id, INTERNAL_ERROR, f"{type(e).__name__}: {e}")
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
    for line in sys.stdin:
        if not line.strip():
            continue
        resp = handle(line)
        if resp is not None: print(json.dumps(resp), flush=True)
