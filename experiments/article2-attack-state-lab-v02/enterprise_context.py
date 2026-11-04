"""Observation correlation for enterprise telemetry, separate from model features.

Identity enrichment is an explicitly trusted input from a collector/IAM/VPN/EDR
join, never fields copied from client headers or an IP allowlist. Each binding
requires a verified authority, an event/session key and a finite validity window.
The caller must verify that server request/session IDs are authentic and unique
within the declared sensor. This module does not authenticate log producers.
Unresolved events remain isolated, ambiguous network observations.

Verified server-session correlation does not authenticate the source. The
correlation.identity_verified field is a legacy alias of entity_verified, not
the Source Trust Context flag with the same name.
"""
from __future__ import annotations
import argparse
import hashlib
import ipaddress
import json
import math
from collections import defaultdict
from pathlib import Path

AUTHORITIES={"iam","vpn","endpoint","trusted_proxy","application"}
SELECTORS={"event_id","session_id","request_id","sensor_id","source_ip","client_ip","asset_id"}
FLAGS={"allowlisted","corporate_vpn","identity_verified","managed_device",
       "approved_ticket_active","scope_match","window_valid"}
EVENT_FIELDS={"event_id","source","occurred_s","received_s","event_type","subject_id",
              "session_id","target","operation","result","route","method","status",
              "object_id","role","bytes","latency_ms","parameter_count","source_available"}
UNKNOWN={"","unknown","-","none","null"}


def _identifier(value):
    return isinstance(value,str) and value.strip().lower() not in UNKNOWN and len(value)<=512


def _finite(value,name):
    if isinstance(value,bool):raise ValueError(f"{name} must be a finite number")
    try:number=float(value)
    except (TypeError,ValueError,OverflowError) as exc:
        raise ValueError(f"{name} must be a finite number") from exc
    if not math.isfinite(number):raise ValueError(f"{name} must be a finite number")
    return number


def _bindings(enrichment):
    if enrichment is None:return []
    bindings=enrichment.get("bindings",[]) if isinstance(enrichment,dict) else enrichment
    if not isinstance(bindings,list):raise ValueError("identity enrichment must contain a bindings list")
    output=[]
    for binding in bindings:
        if not isinstance(binding,dict):raise ValueError("identity binding must be an object")
        if binding.get("verified") is not True:continue
        if binding.get("authority") not in AUTHORITIES:
            raise ValueError("verified binding requires an approved identity authority")
        selector=binding.get("selector",{})
        if not isinstance(selector,dict) or not selector or set(selector)-SELECTORS:
            raise ValueError("identity binding has an invalid selector")
        if not all(_identifier(v) for v in selector.values()):
            raise ValueError("identity selector values must be nonempty strings")
        if not ("event_id" in selector or
                (set(selector)&{"session_id","request_id"} and "sensor_id" in selector)):
            raise ValueError("source IP alone is not an identity selector; bind an event or sensor/session")
        epoch="valid_from_epoch" in binding or "valid_until_epoch" in binding
        lower="valid_from_epoch" if epoch else "valid_from_s"
        upper="valid_until_epoch" if epoch else "valid_until_s"
        lo=_finite(binding.get(lower),lower);hi=_finite(binding.get(upper),upper)
        if lo<0 or hi<=lo:raise ValueError("identity binding validity interval must be nonnegative and increasing")
        context=binding.get("source_context",{})
        if not isinstance(context,dict) or any(k in context and not isinstance(context[k],bool) for k in FLAGS):
            raise ValueError("trusted source context flags must be booleans")
        if "principal_type" in context and not isinstance(context["principal_type"],str):
            raise ValueError("trusted principal_type must be a string")
        for key in ("principal_id","device_id","vpn_session_id"):
            if key in binding and not _identifier(binding[key]):
                raise ValueError(f"trusted {key} must be a nonempty string")
        if "entity_kind" in binding:
            if binding["entity_kind"] != "server_session":
                raise ValueError("unsupported explicit entity_kind")
            if binding["authority"] not in {"application","trusted_proxy"}:
                raise ValueError("server sessions require an application or trusted_proxy authority")
            for key in ("namespace","issuer_sensor_id","server_session_id"):
                if not _identifier(binding.get(key)):
                    raise ValueError(f"server session requires a nonempty {key}")
            if "sensor_id" not in selector:
                raise ValueError("server session selectors require an explicit sensor_id")
            if any(key in binding for key in ("principal_id","device_id","vpn_session_id")):
                raise ValueError("anonymous server sessions cannot assert a principal, device or VPN identity")
        elif any(key in binding for key in ("server_session_id","issuer_sensor_id")):
            raise ValueError("server session identifiers require entity_kind=server_session")
        output.append((binding,selector,epoch,lo,hi))
    return output


def _proxy_networks(addresses):
    try:return [ipaddress.ip_network(a,strict=False) for a in addresses]
    except (TypeError,ValueError) as exc:raise ValueError("trusted proxies must be explicit IP addresses or networks") from exc


def resolve_client_address(event,trusted_proxies=()):
    """Resolve only the rightmost untrusted hop behind an explicitly trusted peer.

    A forwarded address supplies network context; it never verifies identity.
    Prefixes left of the first untrusted hop are not trusted as client identity.
    """
    networks=_proxy_networks(trusted_proxies)
    peer=str(event.get("peer_ip",event.get("subject_id","unknown")))
    forwarded=event.get("forwarded_for")
    try:peer_address=ipaddress.ip_address(peer)
    except ValueError:return {"client_ip":peer,"forwarded_used":False,"reasons":["invalid_peer_address"]}
    trusted=lambda addr:any(addr.version==net.version and addr in net for net in networks)
    if not forwarded:return {"client_ip":str(peer_address),"forwarded_used":False,"reasons":[]}
    if not trusted(peer_address):
        return {"client_ip":str(peer_address),"forwarded_used":False,"reasons":["untrusted_forwarded_header_ignored"]}
    try:
        if not isinstance(forwarded,str):raise ValueError("invalid forwarded chain")
        hops=forwarded.split(",")
        if not 1<=len(hops)<=16:raise ValueError("invalid forwarded chain length")
        chain=[ipaddress.ip_address(hop.strip()) for hop in hops]+[peer_address]
    except ValueError:
        return {"client_ip":str(peer_address),"forwarded_used":False,"reasons":["invalid_forwarded_chain"]}
    while chain and trusted(chain[-1]):chain.pop()
    if not chain:return {"client_ip":str(peer_address),"forwarded_used":False,"reasons":["forwarded_chain_has_no_untrusted_client"]}
    return {"client_ip":str(chain[-1]),"forwarded_used":True,
            "reasons":["unverified_forwarded_prefix_ignored"] if len(chain)>1 else []}


def _entity(binding):
    principal=binding.get("principal_id");device=binding.get("device_id")
    namespace=binding.get("namespace","organization")
    if not _identifier(namespace):raise ValueError("identity namespace must be a nonempty string")
    if binding.get("entity_kind") == "server_session":
        return ("verified_server_session",namespace,binding["issuer_sensor_id"],binding["server_session_id"])
    if _identifier(principal):
        return ("verified_principal_device",namespace,principal,device) if _identifier(device) else (
            "verified_principal",namespace,principal)
    vpn=binding.get("vpn_session_id")
    if binding["authority"]=="vpn" and _identifier(vpn):return ("verified_session",namespace,"vpn",vpn)
    if binding["authority"]=="endpoint" and _identifier(device):return ("verified_session",namespace,"device",device)
    return None


def _resolve(event,bindings,trusted_proxies):
    network=resolve_client_address(event,trusted_proxies)
    observed={**event,"source_ip":str(event.get("peer_ip",event.get("subject_id","unknown"))),
              "client_ip":network["client_ip"]}
    candidates=[]
    for binding,selector,epoch,lo,hi in bindings:
        value=event.get("occurred_epoch") if epoch else event.get("occurred_s")
        if value is None:continue
        instant=_finite(value,"binding observation time")
        if lo<=instant<hi and all(str(observed.get(k,""))==v for k,v in selector.items()):
            entity=_entity(binding)
            if entity is not None:candidates.append((entity,binding))
    distinct={entity for entity,b in candidates}
    reasons=list(network["reasons"])
    if len(distinct)==1:
        entity,binding=candidates[0]
        # Multiple matching authorities may agree on identity yet disagree about
        # authorization. Keep only flags all matching authorities explicitly affirm.
        contexts=[b.get("source_context",{}) for e,b in candidates]
        context={key:all(c.get(key,False) is True for c in contexts) for key in FLAGS}
        anonymous=entity[0]=="verified_server_session"
        # Legacy principal/device/VPN bindings already attest source identity
        # when this flag is absent. An explicit denial always wins. A server
        # session proves only correlation, even if its context claims identity.
        context["identity_verified"]=(not anonymous and
                                      all(c.get("identity_verified",True) is True for c in contexts))
        principal_types={c.get("principal_type","unknown") for c in contexts}
        context["principal_type"]=(next(iter(principal_types))
                                   if not anonymous and len(principal_types)==1 else "unknown")
        scope=("session" if anonymous or entity[0]=="verified_session" and entity[2]=="vpn"
               else "device" if entity[0]=="verified_session" else
               "principal_device" if entity[0]=="verified_principal_device" else "principal")
        return entity,{"basis":entity[0],"entity_verified":True,"entity_scope":scope,
                       "identity_verified":True,"ambiguous":False,
                       "applicability":"identity_correlated","reasons":reasons,
                       "forwarded_address_used":network["forwarded_used"]},context
    reasons.append("conflicting_verified_bindings" if distinct else "no_current_verified_identity_binding")
    context=dict(event.get("source_context") or {})
    context={k:v for k,v in context.items() if k in FLAGS or k=="principal_type"}
    context["identity_verified"]=False
    context["principal_type"]="unknown"
    # Do not turn a NAT address, client-supplied request ID or an unverified
    # session string into a multi-client autonomous-actor history.
    fingerprint=hashlib.sha256(json.dumps({k:event.get(k) for k in sorted(EVENT_FIELDS)},
                                        sort_keys=True,default=str).encode()).hexdigest()
    return ("network_only",fingerprint),{"basis":"network_only","entity_verified":False,
             "entity_scope":"network_observation","identity_verified":False,
             "ambiguous":True,"applicability":"network_observation_only","reasons":reasons,
             "forwarded_address_used":network["forwarded_used"]},context


def build_windows(events,*,window_seconds=1,identity_enrichment=None,trusted_proxies=()):
    """Build runtime JSONL windows without deriving actor identity from IP.

    Trusted bindings have selector {event_id:...} or a sensor_id plus verified
    server session_id/request_id; optional asset/source/client selectors narrow
    the binding. Epoch bounds require occurred_epoch emitted by ingestion;
    explicit valid_from_s/valid_until_s bounds use the run-relative clock.
    Anonymous server sessions additionally require entity_kind=server_session,
    namespace, issuer_sensor_id and server_session_id from the trusted producer.
    Such sessions never grant Source Trust identity or test authorization.
    """
    width=_finite(window_seconds,"window_seconds")
    if width<=0:raise ValueError("window_seconds must be positive")
    bindings=_bindings(identity_enrichment);_proxy_networks(trusted_proxies)
    grouped=defaultdict(list);metadata={}
    for event in events:
        if not isinstance(event,dict):raise ValueError("event must be an object")
        context=event.get("source_context") or {}
        if not isinstance(context,dict) or any(k in context and not isinstance(context[k],bool) for k in FLAGS):
            raise ValueError("source context flags must be booleans")
        occurred=_finite(event.get("occurred_s"),"occurred_s")
        received=_finite(event.get("received_s"),"received_s")
        if occurred<0 or received<occurred:raise ValueError("events require 0 <= occurred_s <= received_s")
        if "occurred_epoch" in event and _finite(event["occurred_epoch"],"occurred_epoch")<0:
            raise ValueError("occurred_epoch must be nonnegative")
        entity,correlation,context=_resolve(event,bindings,trusted_proxies)
        family="enterprise-"+hashlib.sha256(json.dumps(entity,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()[:24]
        index=int(received//width)
        key=(family,index)
        clean={k:v for k,v in event.items() if k in EVENT_FIELDS}
        clean.update(occurred_s=occurred,received_s=received,source_context=context,
                     source_context_present=bool(event.get("source_context")) or correlation["identity_verified"])
        grouped[key].append(clean)
        if key not in metadata:metadata[key]=correlation
        else:
            metadata[key]["reasons"]=sorted(set(metadata[key]["reasons"]+correlation["reasons"]))
            metadata[key]["forwarded_address_used"] |= correlation["forwarded_address_used"]
    return [{"family_id":family,"window_index":index,
             "clock_domain":"run_relative","window_seconds":width,
             "window_start_s":index*width,"window_end_s":(index+1)*width,
             "events":sorted(grouped[(family,index)],key=lambda e:(e["received_s"],str(e.get("event_id","")))),
             "correlation":metadata[(family,index)]}
            for family,index in sorted(grouped)]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events",required=True,help="observation-only event JSONL")
    parser.add_argument("--identity-context",help="trusted enrichment JSON with bindings")
    parser.add_argument("--trusted-proxy",action="append",default=[])
    parser.add_argument("--window-seconds",type=float,default=1)
    parser.add_argument("--output",required=True)
    args=parser.parse_args()
    events=[json.loads(line) for line in Path(args.events).read_text(encoding="utf-8").splitlines() if line.strip()]
    enrichment=json.loads(Path(args.identity_context).read_text(encoding="utf-8")) if args.identity_context else None
    windows=build_windows(events,window_seconds=args.window_seconds,identity_enrichment=enrichment,
                          trusted_proxies=args.trusted_proxy)
    destination=Path(args.output);destination.parent.mkdir(parents=True,exist_ok=True)
    with destination.open("x",encoding="utf-8") as handle:
        for row in windows:handle.write(json.dumps(row,ensure_ascii=False,allow_nan=False)+"\n")
    print(json.dumps({"windows":len(windows),"identity_correlated":sum(not w["correlation"]["ambiguous"] for w in windows),
                      "network_only_ambiguous":sum(w["correlation"]["ambiguous"] for w in windows)},indent=2))


if __name__=="__main__":main()
