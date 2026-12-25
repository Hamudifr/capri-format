#!/usr/bin/env python3
"""Bounded open-document tests. Run: python3 -m unittest test_capri_lsp -v"""
import unittest
from unittest import mock

import capri_lsp as L

DOC = "@1 f alpha body\n"


def server():
    sent = []
    srv = L.Server()
    srv.initialized = True
    return srv, sent


def open_doc(srv, uri, text=DOC):
    srv.handle({"jsonrpc": "2.0", "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": uri, "text": text,
                                            "version": 1}}})


def change_doc(srv, uri, text):
    srv.handle({"jsonrpc": "2.0", "method": "textDocument/didChange",
                "params": {"textDocument": {"uri": uri, "version": 2},
                           "contentChanges": [{"text": text}]}})


def limit_diags(sent):
    return [d for m in sent
            for d in m.get("params", {}).get("diagnostics", [])
            if d.get("code") == "limit"]


class BoundedOpenDocs(unittest.TestCase):
    def run_with(self, **bounds):
        srv, sent = server()
        with mock.patch.object(L, "send", sent.append), \
                mock.patch.multiple(L, **bounds):
            yield srv, sent

    def test_per_doc_bound_rejects_and_keeps_last_good(self):
        for srv, sent in self.run_with(MAX_DOC_CHARS=20):
            open_doc(srv, "file:///a.capri", "x" * 21)
            self.assertNotIn("file:///a.capri", srv.docs)
            self.assertEqual(len(limit_diags(sent)), 1)
            open_doc(srv, "file:///a.capri", DOC)
            self.assertEqual(srv.docs["file:///a.capri"], DOC)
            change_doc(srv, "file:///a.capri", "y" * 21)
            self.assertEqual(srv.docs["file:///a.capri"], DOC)  # last good
            self.assertEqual(len(limit_diags(sent)), 2)

    def test_aggregate_bound_counts_all_docs_and_uris(self):
        # uri (14) + DOC (16) = 30 per doc; two fit in 65, third does not
        for srv, sent in self.run_with(MAX_TOTAL_DOC_CHARS=65):
            open_doc(srv, "file:///a.capri")
            open_doc(srv, "file:///b.capri")
            open_doc(srv, "file:///c.capri")
            self.assertEqual(sorted(srv.docs),
                             ["file:///a.capri", "file:///b.capri"])
            self.assertEqual(len(limit_diags(sent)), 1)
            # growing an open doc past the aggregate keeps last good text
            change_doc(srv, "file:///a.capri", DOC + "z" * 10)
            self.assertEqual(srv.docs["file:///a.capri"], DOC)
            # closing frees aggregate room
            srv.handle({"jsonrpc": "2.0", "method": "textDocument/didClose",
                        "params": {"textDocument": {"uri": "file:///b.capri"}}})
            open_doc(srv, "file:///c.capri")
            self.assertIn("file:///c.capri", srv.docs)

    def test_doc_count_bound_and_reopen_same_uri(self):
        for srv, sent in self.run_with(MAX_OPEN_DOCS=2):
            open_doc(srv, "file:///a.capri")
            open_doc(srv, "file:///b.capri")
            open_doc(srv, "file:///c.capri")
            self.assertNotIn("file:///c.capri", srv.docs)
            self.assertEqual(len(limit_diags(sent)), 1)
            open_doc(srv, "file:///a.capri", "@2 f beta body\n")  # replace ok
            self.assertEqual(srv.docs["file:///a.capri"], "@2 f beta body\n")

    def test_oversize_uri_rejected(self):
        for srv, sent in self.run_with(MAX_URI_CHARS=10):
            open_doc(srv, "file:///toolong.capri")
            self.assertEqual(srv.docs, {})

    def test_defaults_are_bounded(self):
        self.assertGreater(L.MAX_OPEN_DOCS, 0)
        self.assertGreater(L.MAX_DOC_CHARS, 0)
        self.assertGreaterEqual(L.MAX_TOTAL_DOC_CHARS, L.MAX_DOC_CHARS)


if __name__ == "__main__":
    unittest.main()


class NullParamsLifecycle(unittest.TestCase):
    def test_shutdown_with_null_params_then_exit_zero(self):
        srv, sent = server()
        with mock.patch.object(L, "send", sent.append):
            srv.handle({"jsonrpc": "2.0", "id": 2, "method": "shutdown",
                        "params": None})
            self.assertTrue(srv.shutdown)
            self.assertEqual(sent[-1].get("result"), None)
            self.assertNotIn("error", sent[-1])
            srv.handle({"jsonrpc": "2.0", "method": "exit", "params": None})
            self.assertEqual(srv.exit_code, 0)
