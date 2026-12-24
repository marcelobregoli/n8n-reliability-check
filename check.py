#!/usr/bin/env python3
"""Offline static reliability checks for exported n8n workflow JSON.

No network access. Never executes workflows. Findings are heuristics, not certification.
"""
from __future__ import annotations
import argparse, json, re, sys
from pathlib import Path
from collections import Counter

SECRET_PATTERNS = [
    ("hardcoded-api-key", re.compile(r"(?i)(api[_-]?key|access[_-]?token|client[_-]?secret|password|authorization)\s*[:=]\s*['\"]?([A-Za-z0-9_./+=-]{12,})")),
    ("private-key-material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("bearer-token", re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{16,}")),
]
SIDE_EFFECT_HINTS = ("http request", "gmail", "send email", "email send", "smtp", "telegram", "slack", "discord", "postgres", "mysql", "mongo", "hubspot", "salesforce", "stripe", "shopify", "webhook")
VOLATILE_IDEMPOTENCY_VALUE = re.compile(r"(?i)(\$(?:now|today)\b|\bDate\.now\s*\(|\bnew\s+Date\s*\(|\bMath\.random\s*\(|\b(?:crypto\.)?randomUUID\s*\()")


def walk_strings(value, path="$", depth=0):
    if depth > 30:
        return
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from walk_strings(v, f"{path}.{k}", depth + 1)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from walk_strings(v, f"{path}[{i}]", depth + 1)


def finding(out, severity, code, node, message, evidence=""):
    out.append({"severity": severity, "code": code, "node": node or "(workflow)", "message": message, "evidence": evidence[:180]})

def has_idempotency_key(value, depth=0):
    """Detect a configured idempotency-key field/header without inspecting its value."""
    if depth > 30:
        return False
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = re.sub(r"[^a-z]", "", str(key).lower())
            if "idempotencykey" in normalized and child not in (None, "", False):
                return True
            if str(key).lower() in ("name", "key") and isinstance(child, str):
                if child.strip().lower().replace("_", "-") == "idempotency-key":
                    return True
            if has_idempotency_key(child, depth + 1):
                return True
    elif isinstance(value, list):
        return any(has_idempotency_key(item, depth + 1) for item in value)
    return False


def idempotency_key_values(value, depth=0):
    """Yield configured idempotency-key values without exposing them in findings."""
    if depth > 30:
        return
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = re.sub(r"[^a-z]", "", str(key).lower())
            if "idempotencykey" in normalized and child not in (None, "", False):
                yield child
            if str(key).lower() in ("name", "key") and isinstance(child, str):
                if child.strip().lower().replace("_", "-") == "idempotency-key" and isinstance(value.get("value"), (str, int, float)):
                    yield value["value"]
            yield from idempotency_key_values(child, depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from idempotency_key_values(item, depth + 1)


def has_volatile_idempotency_key(value):
    """Flag clearly time/random-derived keys that change when a node is retried."""
    return any(isinstance(item, str) and VOLATILE_IDEMPOTENCY_VALUE.search(item) for item in idempotency_key_values(value))


def analyze(doc):
    out=[]
    if not isinstance(doc, dict):
        raise ValueError("workflow root must be a JSON object")
    nodes=doc.get("nodes", [])
    connections=doc.get("connections", {})
    if not isinstance(nodes, list):
        raise ValueError("nodes must be an array")
    if not isinstance(connections, dict):
        raise ValueError("connections must be an object")
    names=[n.get("name") for n in nodes if isinstance(n,dict)]
    counts=Counter(names)
    for name,count in counts.items():
        if name and count > 1:
            finding(out,"high","duplicate-node-name",name,f"Node name occurs {count} times; connections and diagnostics become ambiguous.")
    known=set(names)
    for i,n in enumerate(nodes):
        if not isinstance(n,dict):
            finding(out,"high","invalid-node",f"index {i}","Node entry is not an object."); continue
        name=n.get("name") or f"node[{i}]"
        typ=str(n.get("type", ""))
        params=n.get("parameters", {})
        for path,s in walk_strings(params, f"node[{name}].parameters"):
            for code,pat in SECRET_PATTERNS:
                if pat.search(s):
                    finding(out,"critical",code,name,"Possible secret embedded in workflow parameters; inspect and rotate if real.",path)
        # HTTP Request timeout defaults vary by node version/runtime. An explicit
        # bound makes the intended upstream latency budget reviewable in exports.
        if typ.lower() == "n8n-nodes-base.httprequest":
            options = params.get("options", {}) if isinstance(params, dict) else {}
            timeout = options.get("timeout") if isinstance(options, dict) else None
            if timeout in (None, ""):
                finding(out,"medium","http-timeout-implicit",name,"HTTP Request has no explicit timeout; runtime defaults vary by node version and can leave executions waiting longer than the workflow's intended latency budget. Set a bounded timeout appropriate to the upstream service.")
        # Explicitly configured continue-on-fail hides errors unless downstream handling exists.
        if n.get("continueOnFail") is True or n.get("onError") in ("continueRegularOutput","continueErrorOutput"):
            finding(out,"high","error-continuation",name,"Node is configured to continue after an error; verify a connected failure path and alerting.",str(n.get("onError") or "continueOnFail=true"))
        if n.get("retryOnFail") is True:
            wait=n.get("maxTries")
            if not isinstance(wait,int) or wait < 1:
                finding(out,"medium","retry-bound-unclear",name,"Retry is enabled but maxTries is absent or invalid; confirm the runtime retry bound.")
            side_effect_text = re.sub(r"([a-z])([A-Z])", r"\1 \2", typ + " " + str(n.get("name", ""))).lower()
            side_effect_like = any(h in side_effect_text for h in SIDE_EFFECT_HINTS)
            http_read_only = "httprequest" in typ.lower() and str(params.get("method", "")).upper() in ("GET", "HEAD")
            if side_effect_like and not http_read_only and not n.get("disabled", False):
                if has_idempotency_key(params):
                    if has_volatile_idempotency_key(params):
                        finding(out,"high","retry-idempotency-unstable",name,"A configured idempotency key uses a time- or random-derived value that can change on retry, defeating deduplication; use a stable event or execution identifier and destination-side enforcement.")
                    else:
                        finding(out,"medium","retry-idempotency-unverified",name,"A side-effect-like node retries and an idempotency-key field is configured; verify the expression is stable across retries and the destination enforces it.")
                else:
                    finding(out,"high","retry-after-side-effect",name,"A side-effect-like node retries without a detectable idempotency key. A timeout or lost response can replay an external effect; use destination-enforced idempotency or reconcile before retrying.")
        if typ.endswith(".webhook") or typ.lower().endswith("webhook"):
            auth=str(params.get("authentication", "none")).lower()
            if auth in ("none", "", "undefined"):
                finding(out,"high","webhook-no-auth",name,"Webhook appears to have no node-level authentication; verify upstream access controls.")
        # Credential references should be named, not embedded as raw credential-like strings.
        creds=n.get("credentials")
        if isinstance(creds,dict):
            for cred_type,cred in creds.items():
                if isinstance(cred,dict) and not cred.get("name"):
                    finding(out,"medium","credential-reference-unlabelled",name,f"Credential reference for {cred_type} has no visible name.")
        if not n.get("disabled",False) and any(h in re.sub(r"([a-z])([A-Z])", r"\1 \2", typ+" "+str(n.get("name",""))).lower() for h in SIDE_EFFECT_HINTS):
            if n.get("executeOnce") is True:
                finding(out,"info","execute-once-side-effect",name,"Side-effect-like node is executeOnce; verify this matches intended per-item behavior.")
    # Validate connection references and detect unreachable/orphan nodes conservatively.
    referenced=set()
    for source, outputs in connections.items():
        if source not in known:
            finding(out,"high","unknown-connection-source",source,"Connection source does not match a node name.")
        if not isinstance(outputs,dict):
            finding(out,"high","invalid-connection-map",source,"Connection map is not an object."); continue
        for _, lanes in outputs.items():
            if not isinstance(lanes,list): continue
            for lane in lanes:
                if not isinstance(lane,list): continue
                for edge in lane:
                    if isinstance(edge,dict):
                        target=edge.get("node")
                        if target: referenced.add(target)
                        if target and target not in known:
                            finding(out,"high","unknown-connection-target",source,f"Connection points to missing node: {target}.")
    trigger_names={n.get("name") for n in nodes if isinstance(n,dict) and any(x in str(n.get("type","" )).lower() for x in ("trigger","webhook","schedule"))}
    if not trigger_names and nodes:
        finding(out,"medium","no-obvious-trigger",None,"No trigger, webhook or schedule node was detected; confirm this is an intentionally callable sub-workflow.")
    for n in nodes:
        if isinstance(n,dict) and n.get("name") and n.get("name") not in trigger_names and n.get("name") not in referenced and len(nodes)>1:
            finding(out,"medium","unreferenced-node",n.get("name"),"Node is not targeted by any connection; it may be intentionally disabled or disconnected.")
    # A missing error workflow is a prompt for review, not automatically a defect.
    if nodes and not any(isinstance(n,dict) and "errortrigger" in str(n.get("type","" )).lower() for n in nodes):
        finding(out,"info","no-error-trigger",None,"No Error Trigger node in this export; confirm failures are handled by another workflow or external monitor.")
    rank={"critical":0,"high":1,"medium":2,"low":3,"info":4}
    out.sort(key=lambda x:(rank.get(x["severity"],9),x["code"],x["node"]))
    return out


def main():
    ap=argparse.ArgumentParser(description="Offline, heuristic n8n workflow reliability checker")
    ap.add_argument("workflow",type=Path,help="Path to an n8n workflow JSON export")
    ap.add_argument("--json",action="store_true",help="Emit machine-readable JSON")
    ap.add_argument("--markdown",type=Path,help="Write a Markdown report to this path")
    args=ap.parse_args()
    try:
        doc=json.loads(args.workflow.read_text(encoding="utf-8"))
        findings=analyze(doc)
    except (OSError,json.JSONDecodeError,ValueError) as e:
        print(f"ERROR: {e}",file=sys.stderr); return 2
    summary={s:sum(f["severity"]==s for f in findings) for s in ("critical","high","medium","low","info")}
    result={"file":args.workflow.name,"nodes":len(doc.get("nodes",[])),"summary":summary,"findings":findings,"disclaimer":"Static heuristic only. Does not execute workflows, inspect runtime state, prove exploitability, or certify reliability. Review findings against the actual n8n version and deployment."}
    if args.markdown:
        lines=[f"# n8n Reliability Check — {result['file']}", "", f"**Nodes:** {result['nodes']}", "", "## Summary", ""]
        lines += [f"- {k.title()}: {v}" for k,v in summary.items()]
        lines += ["", "## Findings", ""]
        if findings:
            for f in findings:
                lines += [f"### {f['severity'].upper()} — {f['code']}", "", f"**Node:** {f['node']}", "", f["message"], ""]
        else:
            lines += ["No findings from the enabled static checks.", ""]
        lines += ["## Limitations", "", result["disclaimer"], ""]
        args.markdown.write_text("\n".join(lines),encoding="utf-8")
    if args.json:
        print(json.dumps(result,indent=2))
    elif not args.markdown:
        print(f"n8n Reliability Check — {result['file']}\nNodes: {result['nodes']} | " + " | ".join(f"{k}: {v}" for k,v in summary.items()))
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['code']} — {f['node']}: {f['message']}")
        print("\nStatic heuristic only; not a runtime audit or certification.")
    return 1 if summary["critical"] or summary["high"] else 0

if __name__=="__main__":
    raise SystemExit(main())