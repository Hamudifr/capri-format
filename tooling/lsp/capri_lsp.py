#!/usr/bin/env python3
"""Minimal LSP server for .capri/.capri3 over stdio (stdlib only).

Supports initialize/initialized/shutdown/exit, incremental
textDocument/didOpen|didChange|didClose (diagnostics from
capri.validate), hover, documentSymbol and completion.

Robustness contract: malformed JSON bodies, bad params and unknown
methods never crash the server; unrecoverable framing errors
(bad/duplicate/missing/oversize Content-Length) get one parse-error
response and a clean exit, since the stream cannot be resynchronised.
All positions/ranges are UTF-16 code units, per LSP. Hover markdown
escapes record text so a record can never inject markup/links.

Open documents are bounded (count, per-document, and aggregate, in
Unicode code points): a didOpen/didChange that would exceed a bound is
rejected -- the last good text (if any) is kept, never evicted -- and a
single `limit` error diagnostic is published for that URI. Bounds:
MAX_OPEN_DOCS documents, MAX_DOC_CHARS per document (the SDK MAX_TEXT),
MAX_TOTAL_DOC_CHARS across all open documents (URIs included).
Tests: python3 -m unittest test_capri_lsp (in this directory).
"""
import json
import math
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import capri as C

MAX_MESSAGE = 10_000_000
MAX_OPEN_DOCS = 256
MAX_DOC_CHARS = 10_000_000        # per document, code points (= SDK MAX_TEXT)
MAX_TOTAL_DOC_CHARS = 20_000_000  # aggregate open docs, URIs included
MAX_URI_CHARS = 8192
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
SERVER_NOT_INITIALIZED = -32002


def send(obj):
    body = json.dumps(obj, ensure_ascii=False, allow_nan=False).encode("utf-8")
    sys.stdout.buffer.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
    sys.stdout.buffer.flush()


class _FramingError(Exception):
    pass


def _reject_constant(name):
    raise ValueError(f"non-standard JSON constant: {name}")


def _no_dup_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key: {k}")
        obj[k] = v
    return obj


def read_msg(stream=None):
    """One framed message -> dict, {'_parse_error': True} for a bad body
    (stream still in sync), None on clean EOF. Raises _FramingError when
    the header itself is unusable and resync is impossible."""
    stream = stream or sys.stdin.buffer
    length = None
    saw_header = False
    while True:
        line = stream.readline(8192)
        if not line:
            if saw_header:
                raise _FramingError("EOF inside headers")
            return None
        if len(line) >= 8192 and not line.endswith(b"\n"):
            raise _FramingError("header line too long")
        saw_header = True
        line = line.strip()
        if not line:
            break
        if b":" not in line:
            raise _FramingError("malformed header")
        name, _, value = line.partition(b":")
        name, value = name.strip().lower(), value.strip()
        if name == b"content-length":
            try:
                n = int(value)
            except ValueError:
                raise _FramingError("bad Content-Length") from None
            if length is not None and n != length:
                raise _FramingError("conflicting Content-Length headers")
            length = n
        elif name == b"content-type":
            if b"charset=" in value.lower() and \
                    b"utf-8" not in value.lower().split(b"charset=", 1)[1]:
                raise _FramingError("unsupported charset")
        # unknown headers are ignored, per LSP base protocol
    if length is None or length < 0 or length > MAX_MESSAGE:
        raise _FramingError("missing/oversize Content-Length")
    body = b""
    while len(body) < length:
        chunk = stream.read(length - len(body))
        if not chunk:
            raise _FramingError("EOF inside body")
        body += chunk
    try:
        return json.loads(body.decode("utf-8"),
                          parse_constant=_reject_constant,
                          object_pairs_hook=_no_dup_keys)
    except (ValueError, RecursionError):
        return {"_parse_error": True}


def utf16_len(s):
    return len(s.encode("utf-16-le")) // 2


def utf16_to_index(s, units):
    """UTF-16 code-unit offset -> Python str index, clamped to the line
    and never splitting a surrogate pair."""
    if units <= 0:
        return 0
    count = 0
    for i, ch in enumerate(s):
        w = 2 if ord(ch) > 0xFFFF else 1
        if count + w > units:
            return i
        count += w
    return len(s)


def _md_escape(s):
    return re.sub(r"([\\`*_{}\[\]()#+\-.!|<>])", r"\\\1", str(s))


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _valid_id(v):
    if v is None or isinstance(v, str):
        return True
    if _is_int(v):
        return abs(v) <= 2 ** 53
    return isinstance(v, float) and math.isfinite(v) and v.is_integer()


class Server:
    def __init__(self):
        self.docs = {}       # uri -> text
        self.versions = {}   # uri -> version or None
        self.initialized = False
        self.shutdown = False
        self.exit_code = None

    # -- helpers ------------------------------------------------------
    def _error(self, mid, code, message):
        send({"jsonrpc": "2.0", "id": mid,
              "error": {"code": code, "message": message}})

    def _total_chars(self, exclude=None):
        return sum(len(u) + len(t) for u, t in self.docs.items()
                   if u != exclude)

    def _bound_error(self, uri, text):
        """None if storing `text` for `uri` stays within bounds, else why."""
        if len(text) > MAX_DOC_CHARS:
            return (f"document too large: {len(text)} chars "
                    f"> {MAX_DOC_CHARS} per-document limit; not stored")
        if uri not in self.docs and len(self.docs) >= MAX_OPEN_DOCS:
            return (f"too many open documents: {MAX_OPEN_DOCS} limit; "
                    f"close one first; not stored")
        total = self._total_chars(exclude=uri) + len(uri) + len(text)
        if total > MAX_TOTAL_DOC_CHARS:
            return (f"open documents too large in aggregate: {total} chars "
                    f"> {MAX_TOTAL_DOC_CHARS} limit; not stored")
        return None

    def diagnostics(self, uri, extra_error=None):
        text = self.docs.get(uri, "")
        doc = C.parse(uri, text)
        lines = text.splitlines()

        def width(ln):  # 1-based issue line -> UTF-16 width
            ln = max(0, ln - 1)
            return utf16_len(lines[ln]) if ln < len(lines) else 0

        diags = [{"range": {"start": {"line": max(0, i["line"] - 1),
                                      "character": 0},
                            "end": {"line": max(0, i["line"] - 1),
                                    "character": width(i["line"])}},
                  "severity": 1 if i["level"] == "error" else 2,
                  "code": i["code"], "source": "capri",
                  "message": i["message"]}
                 for i in C.validate(doc)]
        if extra_error:
            diags.append({"range": {"start": {"line": 0, "character": 0},
                                    "end": {"line": 0, "character": 0}},
                          "severity": 1, "code": "limit", "source": "capri",
                          "message": extra_error})
        params = {"uri": uri, "diagnostics": diags}
        if self.versions.get(uri) is not None:
            params["version"] = self.versions[uri]
        send({"jsonrpc": "2.0",
              "method": "textDocument/publishDiagnostics", "params": params})

    @staticmethod
    def _doc_params(p):
        """(uri, textDocument) or raise ValueError on bad params."""
        td = p.get("textDocument")
        if not isinstance(td, dict):
            raise ValueError("textDocument must be an object")
        uri = td.get("uri")
        if not isinstance(uri, str) or not uri or len(uri) > MAX_URI_CHARS:
            raise ValueError("textDocument.uri must be a non-empty string "
                             f"of at most {MAX_URI_CHARS} chars")
        return uri, td

    @staticmethod
    def _position(p):
        pos = p.get("position")
        if not isinstance(pos, dict) or not _is_int(pos.get("line")) \
                or not _is_int(pos.get("character")) \
                or pos["line"] < 0 or pos["character"] < 0:
            raise ValueError("position must have non-negative integer "
                             "line/character")
        return pos["line"], pos["character"]

    def _apply_changes(self, text, changes):
        """Apply didChange contentChanges atomically: full-text or
        incremental range edits (UTF-16 positions). Any invalid change
        leaves the document untouched."""
        if not isinstance(changes, list) or not changes:
            raise ValueError("contentChanges must be a non-empty array")
        new = text
        for ch in changes:
            if not isinstance(ch, dict) or not isinstance(ch.get("text"), str):
                raise ValueError("each change needs a text string")
            rng = ch.get("range")
            if rng is None:
                new = ch["text"]
                continue
            if not isinstance(rng, dict):
                raise ValueError("range must be an object")
            start, end = rng.get("start"), rng.get("end")
            for pt in (start, end):
                if not isinstance(pt, dict) or not _is_int(pt.get("line")) \
                        or not _is_int(pt.get("character")) \
                        or pt["line"] < 0 or pt["character"] < 0:
                    raise ValueError("bad range position")
            lines = new.split("\n")
            def offset(pt):
                if pt["line"] >= len(lines):
                    raise ValueError("range line out of bounds")
                idx = utf16_to_index(lines[pt["line"]], pt["character"])
                return sum(len(l) + 1 for l in lines[:pt["line"]]) + idx
            a, b = offset(start), offset(end)
            if b < a:
                raise ValueError("range end before start")
            if len(new) - (b - a) + len(ch["text"]) > MAX_DOC_CHARS:
                raise ValueError("change exceeds per-document limit")
            new = new[:a] + ch["text"] + new[b:]
        if len(new) > MAX_DOC_CHARS:
            raise ValueError("change exceeds per-document limit")
        return new

    # -- main dispatch --------------------------------------------------
    def handle(self, m):
        if not isinstance(m, dict) or m.get("_parse_error"):
            self._error(None, PARSE_ERROR, "parse error")
            return
        method = m.get("method")
        is_request = "id" in m
        mid = m.get("id")
        if is_request and not _valid_id(mid):
            self._error(None, INVALID_REQUEST, "invalid id")
            return
        if not isinstance(method, str):
            if is_request:
                self._error(mid, INVALID_REQUEST, "method must be a string")
            return
        if m.get("jsonrpc") not in (None, "2.0"):
            if is_request:
                self._error(mid, INVALID_REQUEST, "jsonrpc must be 2.0")
            return
        p = m.get("params", {})
        if p is None:  # LSP void params (e.g. shutdown) arrive as null
            p = {}
        if not isinstance(p, dict):
            if is_request:
                self._error(mid, INVALID_PARAMS, "params must be an object")
            return
        # lifecycle gates
        if method == "exit" and not is_request:
            self.exit_code = 0 if self.shutdown else 1
            return
        if not self.initialized and method != "initialize":
            if is_request:
                self._error(mid, SERVER_NOT_INITIALIZED,
                            "server not initialized")
            return
        if self.shutdown:
            if is_request:
                self._error(mid, INVALID_REQUEST,
                            "server is shut down")
            return
        try:
            self._dispatch(method, mid, is_request, p)
        except ValueError as e:
            if is_request:
                self._error(mid, INVALID_PARAMS, str(e))
        except Exception:  # never crash on one message
            if is_request:
                self._error(mid, INTERNAL_ERROR, "internal error")

    def _dispatch(self, method, mid, is_request, p):
        reply = lambda result: send({"jsonrpc": "2.0", "id": mid,
                                     "result": result})
        if method == "initialize":
            if not is_request:
                return
            if self.initialized:
                self._error(mid, INVALID_REQUEST, "already initialized")
                return
            if "capabilities" in p and not isinstance(p["capabilities"], dict):
                raise ValueError("capabilities must be an object")
            self.initialized = True
            reply({"capabilities": {
                       "positionEncoding": "utf-16",
                       "textDocumentSync": {"openClose": True, "change": 2,
                                            "save": False},
                       "hoverProvider": True,
                       "documentSymbolProvider": True,
                       "completionProvider": {"triggerCharacters": ["@", " "]}},
                   "serverInfo": {"name": "capri-lsp", "version": "0.1.0"}})
        elif method in ("initialized", "$/cancelRequest",
                        "workspace/didChangeConfiguration",
                        "textDocument/didSave"):
            return  # notifications we accept and ignore
        elif method == "textDocument/didOpen":
            uri, td = self._doc_params(p)
            if not isinstance(td.get("text"), str):
                raise ValueError("textDocument.text must be a string")
            err = self._bound_error(uri, td["text"])
            if err:  # reject; keep any last good text for this URI
                self.diagnostics(uri, extra_error=err)
                return
            self.docs[uri] = td["text"]
            self.versions[uri] = td.get("version") if _is_int(td.get("version")) else None
            self.diagnostics(uri)
        elif method == "textDocument/didChange":
            uri, td = self._doc_params(p)
            if uri not in self.docs:
                return  # change for unopened doc: ignore, don't invent it
            try:
                new_text = self._apply_changes(
                    self.docs[uri], p.get("contentChanges"))
            except ValueError as e:
                if "per-document limit" in str(e):
                    self.diagnostics(uri, extra_error=str(e) +
                                     "; change not stored")
                return  # keep last good text; notification can't error
            err = self._bound_error(uri, new_text)
            if err:  # aggregate bound: keep last good text, say why
                self.diagnostics(uri, extra_error=err)
                return
            self.docs[uri] = new_text
            if _is_int(td.get("version")):
                self.versions[uri] = td["version"]
            self.diagnostics(uri)
        elif method == "textDocument/didClose":
            uri, _ = self._doc_params(p)
            self.docs.pop(uri, None)
            self.versions.pop(uri, None)
            send({"jsonrpc": "2.0",
                  "method": "textDocument/publishDiagnostics",
                  "params": {"uri": uri, "diagnostics": []}})
        elif method == "textDocument/hover":
            if not is_request:
                return
            uri, _ = self._doc_params(p)
            line, _char = self._position(p)
            text = self.docs.get(uri, "")
            doc = C.parse(uri, text)
            kinds = C.KINDS1 if doc.version == "1" else C.KINDS
            rec = next((r for r in doc.records if r.line_no == line + 1), None)
            if not rec:
                reply(None)
                return
            lines = text.splitlines()
            width = utf16_len(lines[line]) if line < len(lines) else 0
            flags = ", ".join(_md_escape(f) for f in rec.flags) or "none"
            reply({"contents": {"kind": "markdown", "value":
                        f"**@{_md_escape(rec.uid)} {_md_escape(rec.kind)}** "
                        f"({_md_escape(kinds.get(rec.kind, 'unknown'))}) "
                        f"src {rec.file_idx}:{rec.src_line} "
                        f"flags={flags} stale={rec.stale}\n\n"
                        f"{_md_escape(rec.text)}"},
                   "range": {"start": {"line": line, "character": 0},
                             "end": {"line": line, "character": width}}})
        elif method == "textDocument/documentSymbol":
            if not is_request:
                return
            uri, _ = self._doc_params(p)
            text = self.docs.get(uri, "")
            doc = C.parse(uri, text)
            kinds = C.KINDS1 if doc.version == "1" else C.KINDS
            lines = text.splitlines()

            def rng(r):
                ln = max(0, r.line_no - 1)
                width = utf16_len(lines[ln]) if ln < len(lines) else 0
                return {"start": {"line": ln, "character": 0},
                        "end": {"line": ln, "character": width}}

            reply([{"name": f"@{r.uid} {r.kind} {r.text[:40]}",
                    "detail": kinds.get(r.kind, "unknown"), "kind": 15,
                    "range": rng(r), "selectionRange": rng(r)}
                   for r in doc.records])
        elif method == "textDocument/completion":
            if not is_request:
                return
            uri, _ = self._doc_params(p)
            line, char = self._position(p)
            text = self.docs.get(uri, "")
            doc = C.parse(uri, text)
            kinds = C.KINDS1 if doc.version == "1" else C.KINDS
            lines = text.splitlines()
            prefix = ""
            if line < len(lines):
                prefix = lines[line][:utf16_to_index(lines[line], char)]
            kind_items = [{"label": k, "detail": v, "kind": 14,
                           "insertText": k} for k, v in kinds.items()]
            if doc.version == "1":
                field_items = [{"label": f, "detail": "field", "kind": 10,
                                "insertText": f}
                               for f in ("ev=", "exp=", "src=", "conf=",
                                         "scope=", "supersedes=", "rev=",
                                         "tier=", "cost=", "!")]
            else:
                field_items = [{"label": f, "detail": "flag", "kind": 14,
                                "insertText": f} for f in sorted(C.FLAGS)]
            if re.match(r"^@\S+\s+\S*$", prefix):
                items = kind_items
            elif re.match(r"^@\S+\s+\S+\s", prefix):
                items = field_items
            else:
                items = kind_items + field_items
            reply({"isIncomplete": False, "items": items})
        elif method == "shutdown":
            if is_request:
                self.shutdown = True
                reply(None)
        elif is_request:
            self._error(mid, METHOD_NOT_FOUND, f"unknown method: {method}"[:200])
        # unknown notifications are ignored


def main():
    srv = Server()
    while srv.exit_code is None:
        try:
            m = read_msg()
        except _FramingError:
            try:
                send({"jsonrpc": "2.0", "id": None,
                      "error": {"code": PARSE_ERROR,
                                "message": "framing error"}})
            except (BrokenPipeError, OSError):
                pass
            return 1
        if m is None:  # EOF
            return 0 if srv.shutdown else 1
        try:
            srv.handle(m)
        except (BrokenPipeError, OSError):
            return 1
    return srv.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
