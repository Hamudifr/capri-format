"""Tiny MCP-style stdio server: query / validate / propose. No-match abstains."""
import json,sys
import capri_sdk as sdk
TOOLS=[{"name":"capri_query","description":"Query .capri text; abstains on no match","inputSchema":{"type":"object","properties":{"text":{"type":"string"},"q":{"type":"string"}},"required":["text","q"]}},
{"name":"capri_validate","description":"Validate .capri text","inputSchema":{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}},
{"name":"capri_propose","description":"Propose a record (never writes)","inputSchema":{"type":"object","properties":{"kind":{"type":"string"},"body":{"type":"string"}},"required":["kind","body"]}}]
def call(name,a):
    if name=="capri_query":
        hits=sdk.query(sdk.parse(a["text"]),a["q"])
        return {"abstain":not hits,"hits":[{"id":r["id"],"body":r["body"]} for r in hits]}
    if name=="capri_validate": return {"errors":sdk.validate(a["text"])}
    if name=="capri_propose":
        body=" ".join(str(a["body"]).split()); kind=str(a["kind"])[:1]
        return {"proposal":f"@new {kind} ev=unverified {body}","written":False}
    raise ValueError(name)
if __name__=="__main__":
    if "--selftest" in sys.argv:
        assert call("capri_query",{"text":"@1 f Alpha beta gamma\n","q":"zzzqqq"})["abstain"]
        assert not call("capri_query",{"text":"@1 f Alpha beta gamma\n","q":"alpha"})["abstain"]
        assert call("capri_propose",{"kind":"f","body":"x\ny"})["written"] is False
        print("mcp selftest PASS"); raise SystemExit
    for line in sys.stdin:
        req=json.loads(line)
        if req.get("method")=="tools/list": out={"tools":TOOLS}
        else: out=call(req["params"]["name"],req["params"].get("arguments",{}))
        print(json.dumps({"jsonrpc":"2.0","id":req.get("id"),"result":out}),flush=True)
