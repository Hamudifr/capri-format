#!/usr/bin/env python3
"""Minimal LSP server for .capri over stdio (stdlib only).
Supports: initialize, initialized, shutdown, exit, textDocument/didOpen|didChange
(diagnostics from capri.validate), textDocument/hover (kind meaning),
textDocument/documentSymbol (records), textDocument/completion (kinds/flags)."""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import capri as C

def send(obj):
    body=json.dumps(obj).encode()
    sys.stdout.buffer.write(b"Content-Length: %d\r\n\r\n"%len(body)+body); sys.stdout.buffer.flush()
def read_msg():
    length=None
    while True:
        line=sys.stdin.buffer.readline()
        if not line: return None
        line=line.strip()
        if not line: break
        if line.lower().startswith(b"content-length:"):
            try: length=int(line.split(b":",1)[1])
            except ValueError: return {"_parse_error": True}
    if length is None or length<0 or length>10_000_000: return None
    body=sys.stdin.buffer.read(length)
    if len(body)<length: return None
    try: return json.loads(body)
    except ValueError: return {"_parse_error": True}

class Server:
    def __init__(self): self.docs={}; self.shutdown=False
    def diagnostics(self,uri):
        doc=C.parse(uri,self.docs.get(uri,""))
        _lines=self.docs.get(uri,"").splitlines()
        def _w(ln):
            ln=max(0,ln-1); return len(_lines[ln]) if ln<len(_lines) else 1
        diags=[{"range":{"start":{"line":max(0,i["line"]-1),"character":0},
                         "end":{"line":max(0,i["line"]-1),"character":max(1,_w(i["line"]))}},
                "severity":1 if i["level"]=="error" else 2,
                "code":i["code"],"source":"capri","message":i["message"]}
               for i in C.validate(doc)]
        send({"jsonrpc":"2.0","method":"textDocument/publishDiagnostics",
              "params":{"uri":uri,"diagnostics":diags}})
    def handle(self,m):
        if not isinstance(m,dict) or m.get("_parse_error"):
            send({"jsonrpc":"2.0","id":None,
                  "error":{"code":-32700,"message":"parse error"}}); return
        method=m.get("method",""); mid=m.get("id"); p=m.get("params") or {}
        if not isinstance(p,dict): p={}
        reply=lambda result: send({"jsonrpc":"2.0","id":mid,"result":result})
        if method=="initialize":
            reply({"capabilities":{"textDocumentSync":1,"hoverProvider":True,
                   "documentSymbolProvider":True,
                   "completionProvider":{"triggerCharacters":["@"," "]}},
                   "serverInfo":{"name":"capri-lsp","version":"0.1.0"}})
        elif method in ("textDocument/didOpen","textDocument/didChange"):
            td=p.get("textDocument") or {}; uri=td.get("uri","")
            changes=p.get("contentChanges") or [{}]
            self.docs[uri]=td.get("text") if td.get("text") is not None else changes[-1].get("text","")
            self.diagnostics(uri)
        elif method=="textDocument/didClose":
            uri=(p.get("textDocument") or {}).get("uri","")
            self.docs.pop(uri,None)
            send({"jsonrpc":"2.0","method":"textDocument/publishDiagnostics",
                  "params":{"uri":uri,"diagnostics":[]}})
        elif method=="textDocument/hover":
            uri=(p.get("textDocument") or {}).get("uri","")
            line=(p.get("position") or {}).get("line",-1)
            doc=C.parse(uri,self.docs.get(uri,""))
            kinds=C.KINDS1 if doc.version=="1" else C.KINDS
            rec=next((r for r in doc.records if r.line_no==line+1),None)
            reply({"contents":{"kind":"markdown","value":
                   f"**@{rec.uid} {rec.kind}** ({kinds.get(rec.kind,'unknown')}) "
                   f"src {rec.file_idx}:{rec.src_line} flags={rec.flags} stale={rec.stale}\n\n{rec.text}"}}
                  if rec else None)
        elif method=="textDocument/documentSymbol":
            uri=(p.get("textDocument") or {}).get("uri","")
            text=self.docs.get(uri,""); doc=C.parse(uri,text)
            lines=text.splitlines()
            def _range(r):
                ln=max(0,r.line_no-1)
                width=len(lines[ln]) if ln<len(lines) else 0
                return {"start":{"line":ln,"character":0},
                        "end":{"line":ln,"character":width}}
            reply([{"name":f"@{r.uid} {r.kind} {r.text[:40]}","kind":15,
                    "range":_range(r),"selectionRange":_range(r)}
                   for r in doc.records])
        elif method=="textDocument/completion":
            uri=(p.get("textDocument") or {}).get("uri","")
            doc=C.parse(uri,self.docs.get(uri,""))
            kinds=C.KINDS1 if doc.version=="1" else C.KINDS
            items=[{"label":k,"detail":v,"kind":14} for k,v in kinds.items()]
            if doc.version=="1":
                items+=[{"label":f,"detail":"field","kind":14} for f in
                        ("ev=","exp=","src=","conf=","scope=","supersedes=","rev=","tier=","cost=","!")]
            else:
                items+=[{"label":f,"detail":"flag","kind":14} for f in sorted(C.FLAGS)]
            reply(items)
        elif method=="shutdown": self.shutdown=True; reply(None)
        elif method=="exit": raise SystemExit(0 if self.shutdown else 1)
        elif mid is not None:
            send({"jsonrpc":"2.0","id":mid,"error":{"code":-32601,"message":f"unknown {method}"}})
if __name__=="__main__":
    srv=Server()
    while True:
        m=read_msg()
        if m is None: break
        srv.handle(m)
