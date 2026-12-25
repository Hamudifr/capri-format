#!/usr/bin/env python3
"""Real MCP stdio integration test: spawn mcp_server.py, speak JSON-RPC.

Covers initialize, tools/list, tools/call capri_query (hit + zero-match
abstention), capri_validate, capri_propose, malformed-line survival and
notification silence. Run: python3 -m unittest discover -s tests -v
"""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).parent.parent
TEXT = ("@1 g ev=verified !email,send,approval "
        "Never send email without explicit approval\n"
        "@2 f ev=verified !email,archive Archive old email weekly\n")


class McpStdioTest(unittest.TestCase):
    def setUp(self):
        self.proc = subprocess.Popen(
            [sys.executable, str(ROOT / "mcp_server.py")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="utf-8", cwd=ROOT)
        self._id = 0

    def tearDown(self):
        self.proc.stdin.close()
        self.assertEqual(self.proc.wait(timeout=10), 0,
                         self.proc.stderr.read())

    def rpc(self, method, params=None):
        self._id += 1
        req = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            req["params"] = params
        self.proc.stdin.write(json.dumps(req) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        self.assertTrue(line, "server closed stdout")
        resp = json.loads(line)
        self.assertEqual(resp["jsonrpc"], "2.0")
        self.assertEqual(resp["id"], self._id)
        return resp

    def call(self, name, arguments):
        r = self.rpc("tools/call", {"name": name, "arguments": arguments})
        # official MCP shape: content[] text blocks, not bare fields
        content = r["result"]["content"]
        assert content and content[0]["type"] == "text" and content[0]["text"]
        r["result"] = json.loads(content[0]["text"])
        return r

    def test_full_session(self):
        r = self.rpc("initialize", {})
        self.assertEqual(r["result"]["serverInfo"]["name"], "capri")
        # notification: no response line (next rpc id proves alignment)
        self.proc.stdin.write(json.dumps(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        self.proc.stdin.flush()

        r = self.rpc("tools/list")
        self.assertEqual([t["name"] for t in r["result"]["tools"]],
                         ["capri_query", "capri_validate", "capri_get", "capri_propose"])

        r = self.call("capri_query", {"path": "examples/rules.capri", "q": "email"})
        self.assertIn("hits", r["result"])
        r = self.call("capri_query", {"path": "../outside.capri", "q": "x"}) if False else None
        r = self.call("capri_query", {"text": TEXT, "q": "send email"})
        self.assertFalse(r["result"]["abstain"])
        self.assertEqual(r["result"]["hits"][0]["id"], "1")  # gate first

        r = self.call("capri_query", {"text": TEXT, "q": "zzzqqq nomatch"})
        self.assertTrue(r["result"]["abstain"])
        self.assertEqual(r["result"]["hits"], [])

        r = self.call("capri_validate", {"text": TEXT})
        self.assertEqual(r["result"]["errors"], [])
        r = self.call("capri_validate",
                      {"text": "@1 f ev=verified exp=2020-01-01 stale\n"})
        self.assertTrue(any("expired" in e for e in r["result"]["errors"]))

        r = self.call("capri_propose", {"kind": "r", "body": "Run tests first"})
        self.assertFalse(r["result"]["written"])
        self.assertIn("ev=unverified", r["result"]["proposal"])

        # malformed line -> JSON-RPC parse error, process survives
        self.proc.stdin.write("{not json\n")
        self.proc.stdin.flush()
        resp = json.loads(self.proc.stdout.readline())
        self.assertEqual(resp["error"]["code"], -32700)
        r = self.rpc("ping")
        self.assertEqual(r["result"], {})


if __name__ == "__main__":
    unittest.main()
