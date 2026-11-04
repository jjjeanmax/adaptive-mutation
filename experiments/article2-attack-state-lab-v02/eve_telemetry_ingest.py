"""Convert real EVE-NG sensor/application logs into the Lab02 telemetry contract.

Supported inputs:
- Zeek conn.log (tab-separated #fields format)
- Suricata eve.json (JSON Lines)
- Nginx JSON access logs
- journald JSON authentication records
- Lab02 password-free IAM observations (*.iam.jsonl or iam-observations.jsonl)
- Canonical target-native observations (*.native.jsonl); proof requires a
  separate enrolled, hash-pinned collector snapshot at runtime

This module emits observations only. It never reads scenario IDs, ground-truth
labels, ATT&CK labels or evaluator predictions.
"""
from __future__ import annotations
import argparse, hashlib, json, math, re
from datetime import datetime, timezone
from pathlib import Path

DATA_AUTH_UNITS = frozenset({"lab02-data-sshd.service"})

def _epoch(value):
    if value is None or isinstance(value,bool): return None
    try:
        result=float(value)
        return result if math.isfinite(result) and result>=0 else None
    except (TypeError,ValueError,OverflowError): pass
    s=str(value).replace("Z","+00:00")
    try:
        result=datetime.fromisoformat(s).replace(tzinfo=datetime.fromisoformat(s).tzinfo or timezone.utc).timestamp()
        return result if math.isfinite(result) and result>=0 else None
    except (ValueError,OverflowError): return None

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
              "peer_ip":src,"sensor_id":"zeek","asset_id":dst,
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
              "peer_ip":src,"sensor_id":"suricata","asset_id":dst,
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
              "peer_ip":ip,"sensor_id":str(r.get("sensor_id","nginx")),
              "request_id":str(r.get("request_id","unknown")),"asset_id":str(r.get("host","web")),
              "forwarded_for":r.get("http_x_forwarded_for",r.get("x_forwarded_for")),
              "bytes":int(r.get("body_bytes_sent",0) or 0),"latency_ms":float(r.get("request_time",0) or 0)*1000,
              "source_context":{}}

def parse_journald_json(path):
    """Only the separately enrolled data SSH daemon, never operator SSH/sudo."""
    with open(path,encoding="utf-8",errors="replace") as f:
        for n,line in enumerate(f,1):
            if not line.strip():continue
            try:r=json.loads(line)
            except json.JSONDecodeError:continue
            if r.get("_SYSTEMD_UNIT") not in DATA_AUTH_UNITS:continue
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
              "peer_ip":ip,"sensor_id":"journald","asset_id":str(r.get("_HOSTNAME","identity")),
              "status":0 if success else 401,"source_context":{}}


def parse_iam_json(path):
    """An attempted account name is an object, never authenticated identity."""
    with open(path,encoding="utf-8",errors="strict") as stream:
        for n,line in enumerate(stream,1):
            if not line.strip():continue
            record=json.loads(line)
            allowed={"timestamp","sensor_id","request_id","session_id","principal_id",
                     "operation","result","asset_id","peer_ip"}
            required={"timestamp","sensor_id","request_id","session_id","principal_id","operation","result"}
            if not isinstance(record,dict) or not required<=set(record) or set(record)-allowed:
                raise ValueError("invalid password-free IAM observation fields")
            instant=_epoch(record["timestamp"])
            if instant is None or record["operation"]!="auth_attempt" or record["result"] not in {"success","failure"}:
                raise ValueError("invalid native IAM time/action/outcome")
            if any(not isinstance(record[key],str) or not record[key] or len(record[key])>256 for key in required-{"timestamp"}):
                raise ValueError("native IAM identifiers must be bounded strings")
            peer=record.get("peer_ip","unknown")
            yield {"event_id":_event_id("iam",path,n,record),"source":"auth","occurred_epoch":instant,
              "operation":"auth_attempt","result":record["result"],
              "object_id":record["principal_id"],"target":"identity",
              "subject_id":peer,"peer_ip":peer,"sensor_id":record["sensor_id"],
              "session_id":record["session_id"],"request_id":record["request_id"],
              "asset_id":record.get("asset_id","unknown"),"source_context":{}}


def parse_native_outcomes(path):
    """Read observations; a parsed native-looking record is not trusted proof."""
    from enterprise_context import NATIVE_OPERATIONS, _native_json, canonical_native_observation
    required={"schema_version","event_id","sensor_id","asset_id","source","occurred_epoch",
              "native_record_id","boot_id","execution_unit","operation","result","session_id","process_ref"}
    optional={"connection_id","auth_session_id","source_asset_id","target_asset_id"}
    with open(path,encoding="utf-8",errors="strict") as stream:
        for line in stream:
            if not line.strip():continue
            record=_native_json(line)
            if not isinstance(record,dict) or not required<=set(record) or set(record)-required-optional:
                raise ValueError("invalid canonical native observation fields")
            instant=_epoch(record["occurred_epoch"])
            if type(record["schema_version"]) is not int or record["schema_version"]!=1 or instant is None or record["source"] not in {"auth","endpoint"} or record["operation"] not in NATIVE_OPERATIONS or record["result"] not in {"success","failure"}:
                raise ValueError("invalid canonical native observation")
            yield {"event_id":record["event_id"],"source":record["source"],"occurred_epoch":instant,
              "operation":record["operation"],"result":record["result"],
              "session_id":record["session_id"],"target":record.get("target_asset_id",record["asset_id"]),
              "sensor_id":record["sensor_id"],"asset_id":record["asset_id"],
              "subject_id":"unknown","source_context":{},
              "native_observation":canonical_native_observation(record)}

PARSERS={".zeek":parse_zeek,".log":parse_zeek,".jsonl":None,".json":None}

def ingest(paths,output,*,run_start_epoch=None,ingest_lag_s=0.05,source_contexts=None,
           windows_output=None,window_seconds=1,identity_enrichment=None,trusted_proxies=()):
    if not math.isfinite(float(ingest_lag_s)) or float(ingest_lag_s)<0:
        raise ValueError("ingest_lag_s must be finite and nonnegative")
    if run_start_epoch is not None and _epoch(run_start_epoch) is None:
        raise ValueError("run_start_epoch must be finite and nonnegative")
    if windows_output is not None and Path(windows_output).resolve()==Path(output).resolve():
        raise ValueError("events and windows outputs must be different files")
    records=[]
    for path0 in paths:
        path=Path(path0); name=path.name.lower()
        if name.endswith(".native.jsonl"):
            iterator=parse_native_outcomes(path)
        elif name=="iam-observations.jsonl" or name.endswith(".iam.jsonl"):
            iterator=parse_iam_json(path)
        elif "conn.log" in name or name.endswith(".zeek"):
            iterator=parse_zeek(path)
        elif "eve" in name and path.suffix==".json":
            iterator=parse_suricata(path)
        elif "access" in name and path.suffix in {".json",".jsonl"}:
            iterator=parse_nginx_json(path)
        elif "journal" in name or "auth" in name:
            iterator=parse_journald_json(path)
        else:
            raise ValueError(f"unsupported telemetry file (explicit source format required): {path}")
        records.extend(iterator)
    if not records: raise ValueError("no supported telemetry records were parsed")
    origin=float(run_start_epoch) if run_start_epoch is not None else min(r["occurred_epoch"] for r in records)
    if any(r["occurred_epoch"]<origin for r in records):
        raise ValueError("observation precedes the declared run start; timestamps cannot be clamped")
    out=Path(output);out.parent.mkdir(parents=True,exist_ok=True)
    if out.exists():raise FileExistsError(out)
    count=0;emitted=[]
    with out.open("x",encoding="utf-8") as f:
        for r in sorted(records,key=lambda x:(x["occurred_epoch"],x["event_id"])):
            ip=r.get("subject_id","unknown")
            ctx=_context(ip,source_contexts)
            if not ctx:ctx=r.get("source_context",{})
            row={k:v for k,v in r.items() if k not in {"protocol","service"}}
            row["occurred_s"]=float(r["occurred_epoch"])-origin
            row["run_start_epoch"]=origin
            row["received_s"]=row["occurred_s"]+float(ingest_lag_s)
            row["source_context"]=ctx
            f.write(json.dumps(row,separators=(",",":"),ensure_ascii=False,allow_nan=False)+"\n");count+=1
            if windows_output is not None:emitted.append(row)
    metadata={"records":count,"run_start_epoch":origin,"output":str(out),
              "timing":"received_s uses declared simulated ingest lag, not measured sensor delivery",
              "sources":dict(__import__("collections").Counter(r["source"] for r in records))}
    if windows_output is not None:
        from enterprise_context import build_windows
        windows=build_windows(emitted,window_seconds=window_seconds,
                              identity_enrichment=identity_enrichment,trusted_proxies=trusted_proxies)
        target=Path(windows_output);target.parent.mkdir(parents=True,exist_ok=True)
        with target.open("x",encoding="utf-8") as handle:
            for row in windows:handle.write(json.dumps(row,ensure_ascii=False,allow_nan=False)+"\n")
        metadata.update(windows=len(windows),windows_output=str(target),
            identity_correlated_windows=sum(not w["correlation"]["ambiguous"] for w in windows),
            ambiguous_windows=sum(w["correlation"]["ambiguous"] for w in windows))
    return metadata

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--input",action="append",required=True)
    ap.add_argument("--output",required=True)
    ap.add_argument("--run-start-epoch",type=float)
    ap.add_argument("--ingest-lag-s",type=float,default=0.05)
    ap.add_argument("--windows-output",help="optional runtime-window JSONL output")
    ap.add_argument("--window-seconds",type=float,default=1)
    ap.add_argument("--identity-context",help="trusted identity binding JSON; never client headers")
    ap.add_argument("--trusted-proxy",action="append",default=[])
    a=ap.parse_args()
    enrichment=json.loads(Path(a.identity_context).read_text(encoding="utf-8")) if a.identity_context else None
    print(json.dumps(ingest(a.input,a.output,run_start_epoch=a.run_start_epoch,ingest_lag_s=a.ingest_lag_s,
        windows_output=a.windows_output,window_seconds=a.window_seconds,
        identity_enrichment=enrichment,trusted_proxies=a.trusted_proxy),indent=2))
if __name__=="__main__":main()
