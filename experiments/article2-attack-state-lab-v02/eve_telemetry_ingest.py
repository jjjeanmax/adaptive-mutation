"""Convert real EVE-NG sensor/application logs into the Lab02 telemetry contract.

Supported inputs:
- Zeek conn.log (tab-separated #fields format)
- Suricata eve.json (JSON Lines)
- Nginx JSON access logs
- journald JSON authentication records

This module emits observations only. It never reads scenario IDs, ground-truth
labels, ATT&CK labels or evaluator predictions.
"""
from __future__ import annotations
import argparse, hashlib, json, re
from datetime import datetime, timezone
from pathlib import Path

def _epoch(value):
    if value is None: return None
    try: return float(value)
    except (TypeError,ValueError): pass
    s=str(value).replace("Z","+00:00")
    try: return datetime.fromisoformat(s).replace(tzinfo=datetime.fromisoformat(s).tzinfo or timezone.utc).timestamp()
    except ValueError: return None

def _num(value):
    try: return float(value) if value not in (None,"","-","(empty)") else 0.0
    except (TypeError,ValueError): return 0.0

def _event_id(source,path,line,raw):
    digest=hashlib.sha256((str(path)+"|"+str(line)+"|"+json.dumps(raw,sort_keys=True,default=str)).encode()).hexdigest()[:20]
    return f"{source}-{digest}"

def _context(ip,contexts):
    return dict(contexts.get(str(ip),{})) if contexts else {}

def parse_zeek(path):
    fields=None
    with open(path,encoding="utf-8",errors="replace") as f:
        for n,line in enumerate(f,1):
            if line.startswith("#fields"):
                fields=line.rstrip("\n").split("\t")[1:]; continue
            if line.startswith("#") or not line.strip() or fields is None: continue
            vals=line.rstrip("\n").split("\t")
            if len(vals)!=len(fields): continue
            r=dict(zip(fields,vals)); ts=_epoch(r.get("ts"))
            if ts is None: continue
            src=r.get("id.orig_h","unknown"); dst=r.get("id.resp_h","unknown")
            port=r.get("id.resp_p","0")
            target=f"{dst}:port-{port}"
            yield {"event_id":_event_id("zeek",path,n,r),"source":"flow","occurred_epoch":ts,
              "operation":"connection","result":r.get("conn_state","unknown"),
              "target":target,"subject_id":src,"session_id":r.get("uid","unknown"),
              "protocol":r.get("proto","unknown"),"service":r.get("service","unknown"),
              "bytes":int(_num(r.get("orig_bytes"))+_num(r.get("resp_bytes"))),
              "source_context":_context(src,None)}

def parse_suricata(path):
    with open(path,encoding="utf-8",errors="replace") as f:
        for n,line in enumerate(f,1):
            if not line.strip(): continue
            try:r=json.loads(line)
            except json.JSONDecodeError:continue
            ts=_epoch(r.get("timestamp"))
            if ts is None:continue
            et=r.get("event_type","event"); src=r.get("src_ip","unknown"); dst=r.get("dest_ip","unknown")
            if et=="http":
                h=r.get("http",{}); source="http"; op="http_request"
                route=h.get("url","unknown"); method=h.get("http_method","unknown")
                status=h.get("status",0); target=h.get("hostname",dst)
            elif et=="dns":
                source="dns"; op="dns_query"; route=r.get("dns",{}).get("rrname","unknown")
                method="NA"; status=0; target=dst
            elif et=="alert":
                source="waf"; op="security_alert"; route=r.get("alert",{}).get("signature","unknown")
                method="NA"; status=0; target=dst
            else:
                source="flow"; op="connection"; route="unknown"; method="NA"; status=0; target=f"{dst}:port-{r.get('dest_port',0)}"
            yield {"event_id":_event_id("suricata",path,n,r),"source":source,"occurred_epoch":ts,
              "operation":op,"result":"observed","route":str(route),"method":str(method),
              "status":int(status or 0),"target":str(target),"subject_id":src,
              "session_id":r.get("flow_id",r.get("tx_id","unknown")),
              "bytes":int(_num((r.get("flow") or {}).get("bytes_toserver"))+_num((r.get("flow") or {}).get("bytes_toclient"))),
              "source_context":{}}

def parse_nginx_json(path):
    with open(path,encoding="utf-8",errors="replace") as f:
        for n,line in enumerate(f,1):
            if not line.strip():continue
            try:r=json.loads(line)
            except json.JSONDecodeError:continue
            ts=_epoch(r.get("time") or r.get("timestamp") or r.get("@timestamp"))
            if ts is None:continue
            ip=r.get("remote_addr","unknown")
            route=str(r.get("uri") or r.get("request_uri") or "unknown").split("?")[0]
            yield {"event_id":_event_id("nginx",path,n,r),"source":"http","occurred_epoch":ts,
              "operation":"http_request","result":"success" if int(r.get("status",0) or 0)<400 else "denied",
              "route":route,"method":str(r.get("request_method","unknown")).upper(),
              "status":int(r.get("status",0) or 0),"target":str(r.get("host","web")),
              "subject_id":ip,"session_id":str(r.get("request_id","unknown")),
              "bytes":int(r.get("body_bytes_sent",0) or 0),"latency_ms":float(r.get("request_time",0) or 0)*1000,
              "source_context":{}}

def parse_journald_json(path):
    with open(path,encoding="utf-8",errors="replace") as f:
        for n,line in enumerate(f,1):
            if not line.strip():continue
            try:r=json.loads(line)
            except json.JSONDecodeError:continue
            ts=_epoch(r.get("__REALTIME_TIMESTAMP"))
            if ts is not None and ts>1e12:ts/=1e6
            if ts is None:ts=_epoch(r.get("timestamp"))
            if ts is None:continue
            msg=str(r.get("MESSAGE",""))
            if not re.search(r"(sshd|sudo|login|pam)",msg,re.I):continue
            ip_match=re.search(r"(?:from|rhost=)\s*([0-9a-fA-F:.]+)",msg)
            user_match=re.search(r"(?:for|user=)\s+(?:invalid user\s+)?([A-Za-z0-9_.-]+)",msg)
            ip=ip_match.group(1) if ip_match else "unknown"
            success=bool(re.search(r"accepted|session opened|authentication success",msg,re.I))
            yield {"event_id":_event_id("auth",path,n,r),"source":"auth","occurred_epoch":ts,
              "operation":"auth_attempt","result":"success" if success else "failure",
              "target":"identity","object_id":user_match.group(1) if user_match else "unknown",
              "subject_id":ip,"session_id":str(r.get("_SYSTEMD_SESSION","unknown")),
              "status":0 if success else 401,"source_context":{}}

PARSERS={".zeek":parse_zeek,".log":parse_zeek,".jsonl":None,".json":None}

def ingest(paths,output,*,run_start_epoch=None,ingest_lag_s=0.05,source_contexts=None):
    records=[]
    for path0 in paths:
        path=Path(path0); name=path.name.lower()
        if "conn.log" in name or name.endswith(".zeek"):
            iterator=parse_zeek(path)
        elif "eve" in name and path.suffix==".json":
            iterator=parse_suricata(path)
        elif "access" in name and path.suffix in {".json",".jsonl"}:
            iterator=parse_nginx_json(path)
        elif "journal" in name or "auth" in name:
            iterator=parse_journald_json(path)
        elif path.suffix in {".json",".jsonl"}:
            # Try Suricata first, then Nginx JSON.
            iterator=parse_suricata(path)
        else:
            raise ValueError(f"unsupported telemetry file: {path}")
        records.extend(iterator)
    if not records: raise ValueError("no supported telemetry records were parsed")
    origin=float(run_start_epoch) if run_start_epoch is not None else min(r["occurred_epoch"] for r in records)
    out=Path(output);out.parent.mkdir(parents=True,exist_ok=True)
    if out.exists():raise FileExistsError(out)
    count=0
    with out.open("x",encoding="utf-8") as f:
        for r in sorted(records,key=lambda x:(x["occurred_epoch"],x["event_id"])):
            ip=r.get("subject_id","unknown")
            ctx=_context(ip,source_contexts)
            if not ctx:ctx=r.get("source_context",{})
            row={k:v for k,v in r.items() if k not in {"occurred_epoch","protocol","service"}}
            row["occurred_s"]=max(0.0,float(r["occurred_epoch"])-origin)
            row["received_s"]=row["occurred_s"]+float(ingest_lag_s)
            row["source_context"]=ctx
            f.write(json.dumps(row,separators=(",",":"),ensure_ascii=False)+"\n");count+=1
    return {"records":count,"run_start_epoch":origin,"output":str(out),
            "sources":dict(__import__("collections").Counter(r["source"] for r in records))}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--input",action="append",required=True)
    ap.add_argument("--output",required=True)
    ap.add_argument("--run-start-epoch",type=float)
    ap.add_argument("--ingest-lag-s",type=float,default=0.05)
    a=ap.parse_args()
    print(json.dumps(ingest(a.input,a.output,run_start_epoch=a.run_start_epoch,ingest_lag_s=a.ingest_lag_s),indent=2))
if __name__=="__main__":main()
