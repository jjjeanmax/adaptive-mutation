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
import re
import stat
from collections import defaultdict
from pathlib import Path
from types import MappingProxyType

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
            if binding["entity_kind"] not in {"server_session", "authenticated_session"}:
                raise ValueError("unsupported explicit entity_kind")
            if binding["authority"] not in {"application","trusted_proxy"}:
                raise ValueError("server sessions require an application or trusted_proxy authority")
            for key in ("namespace","issuer_sensor_id","server_session_id"):
                if not _identifier(binding.get(key)):
                    raise ValueError(f"server session requires a nonempty {key}")
            if "sensor_id" not in selector:
                raise ValueError("server session selectors require an explicit sensor_id")
            authenticated=binding["entity_kind"]=="authenticated_session"
            if not authenticated and any(key in binding for key in ("principal_id","device_id","vpn_session_id")):
                raise ValueError("anonymous server sessions cannot assert a principal, device or VPN identity")
            if authenticated:
                principal=binding.get("principal_id")
                if (not isinstance(principal,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}",principal)
                        or principal.lower() in UNKNOWN or context.get("identity_verified") is not True
                        or any(key in binding for key in ("device_id","vpn_session_id"))):
                    raise ValueError("authenticated sessions require a real verified principal and separate server session")
                proof=binding.get("authentication_proof")
                if (not isinstance(proof,dict) or set(proof)!={"method","sensor_id","evidence_ref"}
                        or proof["method"] not in {"ldap_session","mutual_tls"}
                        or proof["sensor_id"]!=binding["issuer_sensor_id"] or not _identifier(proof["evidence_ref"])):
                    raise ValueError("authenticated session requires its issuer's actual authentication proof")
            elif "authentication_proof" in binding:
                raise ValueError("anonymous sessions cannot assert authentication proof")
        elif any(key in binding for key in ("server_session_id","issuer_sensor_id")):
            raise ValueError("server session identifiers require entity_kind=server_session")
        elif "authentication_proof" in binding:
            raise ValueError("session authentication proof requires entity_kind=authenticated_session")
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
    if binding.get("entity_kind") == "authenticated_session":
        return ("verified_authenticated_session",namespace,binding["issuer_sensor_id"],binding["server_session_id"],principal)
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
        scope=("session" if entity[0] in {"verified_server_session","verified_authenticated_session"} or entity[0]=="verified_session" and entity[2]=="vpn"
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
    grouped=defaultdict(list);metadata={};native_windows={};native_seen=set();native_event_ids=set()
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
        if "native_observation" in event:
            native=canonical_native_observation(event["native_observation"])
            origin=_finite(event.get("run_start_epoch"),"native run_start_epoch")
            validate_native_projection(event,native,origin)
            stable=(native["sensor_id"],native["asset_id"],native["boot_id"],native["native_record_id"])
            if stable in native_seen or native["event_id"] in native_event_ids:
                raise ValueError("replayed native observation before aggregation")
            native_seen.add(stable);native_event_ids.add(native["event_id"])
            if key in native_windows and native_windows[key]["run_start_epoch"]!=origin:
                raise ValueError("conflicting native run origins")
            native_windows.setdefault(key,{"run_start_epoch":origin,"native_observations":[]})["native_observations"].append(native)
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
             "correlation":metadata[(family,index)],**native_windows.get((family,index),{})}
            for family,index in sorted(grouped)]


_NATIVE_SNAPSHOT_TOKEN = object()
NATIVE_OPERATIONS = {"execution_context", "discovery_action", "remote_connection",
                     "remote_authentication", "remote_session_open", "collection_action"}
COLLECTION_CONTRACT = {"schema_version": 1, "mode": "audited_local_collection",
                       "claim": "collection_only_no_remote_completion"}
NATIVE_REQUIRED = frozenset({"schema_version", "event_id", "sensor_id", "asset_id", "source", "occurred_epoch",
                            "native_record_id", "boot_id", "execution_unit", "operation", "result", "session_id", "process_ref"})
NATIVE_REMOTE = frozenset({"connection_id", "auth_session_id", "source_asset_id", "target_asset_id"})


def canonical_native_observation(item):
    """Full provenance outside feature events, never a small lossy projection."""
    if not isinstance(item,dict) or not NATIVE_REQUIRED<=set(item) or set(item)-NATIVE_REQUIRED-NATIVE_REMOTE:
        raise ValueError("invalid canonical native observation fields")
    if type(item["schema_version"]) is not int or item["schema_version"]!=1:
        raise ValueError("invalid native observation schema")
    if any(not _native_text(item[key]) for key in set(item)-{"schema_version","occurred_epoch"}):
        raise ValueError("native observation references must be bounded strings")
    if item["source"] not in {"endpoint","auth"} or item["operation"] not in NATIVE_OPERATIONS or item["result"] not in {"success","failure"}:
        raise ValueError("invalid canonical native source/action/outcome")
    instant=_finite(item["occurred_epoch"],"native occurred_epoch")
    if instant<0:raise ValueError("negative native absolute event time")
    return {**item,"occurred_epoch":instant}


def validate_native_projection(event,native,origin):
    if origin<0:raise ValueError("negative native run origin")
    target=native.get("target_asset_id",native["asset_id"])
    if any(event.get(key)!=native[key] for key in ("event_id","source","operation","result","session_id")) or event.get("target")!=target:
        raise ValueError("native observation projection mismatch")
    # Check any source metadata still present BEFORE normalization, too. A
    # management-unit record cannot borrow the ID of a data-unit fact.
    for key in NATIVE_REQUIRED|NATIVE_REMOTE:
        if key in event:
            if key not in native or key!="occurred_epoch" and event[key]!=native[key]:
                raise ValueError("native observation provenance mismatch")
    instant=_finite(event.get("occurred_s"),"native relative event time")
    receipt=_finite(event.get("received_s"),"native received_s")
    if instant<0 or receipt<instant:
        raise ValueError("native received_s precedes its observation")
    if abs(origin+instant-native["occurred_epoch"])>1e-6:
        raise ValueError("native absolute time/run origin mismatch")
    if "occurred_epoch" in event and abs(_finite(event["occurred_epoch"],"occurred_epoch")-native["occurred_epoch"])>1e-6:
        raise ValueError("native absolute event time mismatch")


def validate_native_windows(records):
    """Reject stable proof replays before normalization/vectorization.

    Receipt timestamps and window boundaries do not make a repeated native
    record independent. This validates metadata, not collector authentication.
    """
    seen=set();event_ids=set()
    for record in records:
        metadata=record.get("native_observations",[])
        if not isinstance(metadata,list):raise ValueError("native observations must be a list")
        if not metadata:continue
        origin=_finite(record.get("run_start_epoch"),"native run_start_epoch")
        for item in metadata:
            native=canonical_native_observation(item)
            stable=(native["sensor_id"],native["asset_id"],native["boot_id"],native["native_record_id"])
            if stable in seen or native["event_id"] in event_ids:
                raise ValueError("replayed native observation before inference")
            seen.add(stable);event_ids.add(native["event_id"])
            matching=[event for event in record.get("events",[]) if event.get("event_id")==native["event_id"]]
            if len(matching)!=1:
                raise ValueError("replayed or missing native event before inference")
            validate_native_projection(matching[0],native,origin)
    # A repeated event cannot evade batch deduplication by dropping the proof
    # metadata from its second window while changing only the receipt time.
    occurrences=defaultdict(int)
    for record in records:
        for event in record.get("events",[]):
            if event.get("event_id") in event_ids:occurrences[event["event_id"]]+=1
    if any(count!=1 for count in occurrences.values()):
        raise ValueError("replayed or missing native event before inference")


class NativeEvidenceSnapshot:
    """A validated, hash-pinned collector snapshot, never an event-side flag.

    The explicit manifest is a trusted operator/collector input. File hashes
    detect changed bytes, not malicious collectors or fabricated source logs.
    Authenticate the collector and source transport outside this module.
    """
    def __init__(self, facts, policy_hash, snapshot_hash, run_start_epoch, *, _token=None):
        if _token is not _NATIVE_SNAPSHOT_TOKEN:
            raise ValueError("native evidence requires the enrolled snapshot loader")
        self.facts = tuple(MappingProxyType(dict(fact)) for fact in facts)
        self.policy_hash = policy_hash
        self.snapshot_hash = snapshot_hash
        self.run_start_epoch = run_start_epoch
        self.by_event = MappingProxyType({fact["event_id"]: fact for fact in self.facts})


def _native_text(value):
    return isinstance(value, str) and 0 < len(value) <= 256 and value.strip().lower() not in UNKNOWN


def _native_policy(profile):
    policy = profile.get("native_outcome_evidence")
    collection = profile.get("collection_outcome_contract")
    if collection is not None and (collection != COLLECTION_CONTRACT or
            type(collection.get("schema_version")) is not int or policy is None):
        raise ValueError("collection outcomes require the explicit audited local collection contract")
    if policy is None:
        return None
    expected = {"policy_id", "collector_id", "protected_assets", "max_age_s", "sensors"}
    if not isinstance(policy, dict) or set(policy) != expected:
        raise ValueError("invalid native-outcome policy fields")
    if not _native_text(policy["policy_id"]) or not _native_text(policy["collector_id"]):
        raise ValueError("native-outcome policy requires explicit identifiers")
    age = _finite(policy["max_age_s"], "native evidence max_age_s")
    if age < 0:
        raise ValueError("native evidence max_age_s must be nonnegative")
    assets = policy["protected_assets"]
    if not isinstance(assets, list) or not assets or any(not _native_text(a) for a in assets) or len(set(assets)) != len(assets):
        raise ValueError("native evidence requires distinct enrolled target assets")
    if not isinstance(policy["sensors"], dict) or not policy["sensors"]:
        raise ValueError("native evidence requires enrolled sensors")
    for sensor, source in policy["sensors"].items():
        if not _native_text(sensor) or not isinstance(source, dict) or set(source) != {"asset_id", "source", "execution_units"}:
            raise ValueError("invalid enrolled native sensor")
        units = source["execution_units"]
        if source["asset_id"] not in assets or source["source"] not in {"endpoint", "auth"}:
            raise ValueError("native sensor must belong to an enrolled target and source class")
        if not isinstance(units, list) or not units or len(set(units)) != len(units) or any(not _native_text(u) for u in units):
            raise ValueError("native execution-unit inventory is incomplete")
        if any(u in {"ssh.service", "sshd.service", "ssh.socket", "serial-getty@ttyS0.service"} or
               any(term in u.lower() for term in ("ground-truth", "orchestrat", "operator", "gt-controller")) for u in units):
            raise ValueError("management/control execution units cannot supply state evidence")
    return policy


def admit_native_windows(records,profile,snapshot):
    """Corporate input admission before *any* feature vector or state proposal.

    Unknown native observations refuse the batch rather than affecting model
    features or silently disappearing into an empty/benign window. Ordinary
    HTTP/flow observations and profiles without this policy retain their path.
    This input boundary is independent of q3/q4 outcome prerequisites.
    """
    policy=_native_policy(profile)
    if policy is None:return None
    policy_hash=hashlib.sha256(json.dumps(policy,sort_keys=True).encode()).hexdigest()
    if snapshot is not None and (not isinstance(snapshot,NativeEvidenceSnapshot) or snapshot.policy_hash!=policy_hash):
        raise ValueError("native_admission_snapshot_policy_mismatch")
    admitted=0
    specific_fields={"native_record_id","boot_id","execution_unit","process_ref","auth_session_id",
                     "source_asset_id","target_asset_id","native_observation"}
    for record in records:
        metadata=record.get("native_observations",[])
        native_by_id={item["event_id"]:canonical_native_observation(item) for item in metadata}
        for event in record.get("events",[]):
            identifier=event.get("event_id")
            native_marker=(identifier in native_by_id or event.get("operation") in NATIVE_OPERATIONS or
                           bool(specific_fields.intersection(event)) or
                           snapshot is not None and identifier in snapshot.by_event)
            if native_marker and identifier not in native_by_id:
                raise ValueError("native_admission_missing_observation_metadata")
        if not native_by_id:continue
        if snapshot is None:
            raise ValueError("native_admission_missing_snapshot")
        if record.get("clock_domain")!="run_relative" or record.get("run_start_epoch")!=snapshot.run_start_epoch:
            raise ValueError("native_admission_run_origin_mismatch")
        for identifier,native in native_by_id.items():
            if native["operation"]=="collection_action" and profile.get("collection_outcome_contract")!=COLLECTION_CONTRACT:
                raise ValueError("native_admission_collection_contract_missing")
            enrolled=policy["sensors"].get(native["sensor_id"])
            if enrolled is None:
                raise ValueError("native_admission_unenrolled_sensor")
            if native["asset_id"] not in policy["protected_assets"] or native["asset_id"]!=enrolled["asset_id"]:
                raise ValueError("native_admission_asset_mismatch")
            if native["source"]!=enrolled["source"]:
                raise ValueError("native_admission_source_mismatch")
            if native["execution_unit"] not in enrolled["execution_units"]:
                raise ValueError("native_admission_unenrolled_execution_unit")
            fact=snapshot.by_event.get(identifier)
            if fact is None:
                raise ValueError("native_admission_unknown_event_id")
            pinned=canonical_native_observation({key:fact[key] for key in NATIVE_REQUIRED|NATIVE_REMOTE if key in fact})
            if native!=pinned:
                raise ValueError("native_admission_pinned_fact_mismatch")
            admitted+=1
    return {"policy_id":policy["policy_id"],"admitted_native_observations":admitted,
            "snapshot_sha256":snapshot.snapshot_hash if snapshot is not None else None,
            "interpretation":"pre-vectorization native admission; not an attack-state decision"}


def _native_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate native evidence JSON field")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def _native_bytes(path, limit):
    if path.is_symlink():
        raise ValueError("native snapshots cannot use symbolic links")
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ValueError("native snapshot must be a single regular file")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("native snapshot exceeds its size limit")
    return raw


def load_native_evidence(manifest_path, profile):
    """Load target-native facts from an explicitly trusted collector manifest.

    Captures are sibling files, pinned by SHA256. Source/asset/execution-unit
    enrollment comes from the deployment profile, not self-reported booleans.
    No facts are learned from HTTP status, client fields or scenario labels.
    """
    policy = _native_policy(profile)
    if policy is None:
        raise ValueError("native evidence requires an explicit deployment policy")
    path = Path(manifest_path)
    raw_manifest = _native_bytes(path, 65536)
    manifest = _native_json(raw_manifest)
    if not isinstance(manifest, dict) or set(manifest) != {"schema_version", "collector_id", "run_start_epoch", "captures"}:
        raise ValueError("invalid collector snapshot manifest fields")
    if type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1 or manifest["collector_id"] != policy["collector_id"]:
        raise ValueError("collector snapshot is not enrolled")
    origin = _finite(manifest["run_start_epoch"], "run_start_epoch")
    if origin < 0 or not isinstance(manifest["captures"], list) or len(manifest["captures"]) > 32:
        raise ValueError("invalid collector capture inventory")
    facts, event_ids, native_ids, captures, connections, processes = [], set(), set(), set(), {}, {}
    for capture in manifest["captures"]:
        if not isinstance(capture, dict) or set(capture) != {"sensor_id", "asset_id", "source", "path", "sha256", "captured_at_epoch"}:
            raise ValueError("invalid native capture descriptor")
        sensor = capture["sensor_id"]
        enrolled = policy["sensors"].get(sensor)
        if enrolled is None or any(capture[k] != enrolled[k] for k in ("asset_id", "source")):
            raise ValueError("native capture source/asset is not enrolled")
        name = capture["path"]
        digest = capture["sha256"]
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,159}", name) or name in captures:
            raise ValueError("native capture requires a unique sibling filename")
        captures.add(name)
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError("native capture requires a SHA256 pin")
        receipt = _finite(capture["captured_at_epoch"], "captured_at_epoch")
        if receipt < origin:
            raise ValueError("capture receipt precedes its declared run")
        data = _native_bytes(path.parent / name, 16 * 1024 * 1024)
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("native capture checksum mismatch")
        for line in data.decode("utf-8").splitlines():
            if not line.strip():
                continue
            item = _native_json(line)
            required = {"schema_version", "event_id", "sensor_id", "asset_id", "source", "occurred_epoch",
                        "native_record_id", "boot_id", "execution_unit", "operation", "result", "session_id", "process_ref"}
            remote_fields = {"connection_id", "auth_session_id", "source_asset_id", "target_asset_id"}
            if not isinstance(item, dict) or not required <= set(item) or set(item) - required - remote_fields:
                raise ValueError("invalid native outcome fields; labels and arbitrary assertions are forbidden")
            if type(item["schema_version"]) is not int or item["schema_version"] != 1 or any(item[k] != capture[k] for k in ("sensor_id", "asset_id", "source")):
                raise ValueError("native record source differs from its capture")
            if any(not _native_text(item[k]) for k in required - {"schema_version", "occurred_epoch"}):
                raise ValueError("native outcome identifiers must be explicit")
            if item["execution_unit"] not in enrolled["execution_units"] or item["operation"] not in NATIVE_OPERATIONS or item["result"] not in {"success", "failure"}:
                raise ValueError("native action or execution unit is not enrolled")
            if item["operation"] in {"execution_context", "discovery_action", "remote_connection"} and item["source"] != "endpoint":
                raise ValueError("actual execution/connection evidence requires an endpoint source")
            if item["operation"] == "remote_authentication" and item["source"] != "auth":
                raise ValueError("remote authentication requires an auth source")
            if item["operation"].startswith("remote_"):
                if not remote_fields <= set(item) or any(not _native_text(item[k]) for k in remote_fields):
                    raise ValueError("remote action requires native connection and session bindings")
                if item["source_asset_id"] == item["target_asset_id"] or any(item[k] not in policy["protected_assets"] for k in ("source_asset_id", "target_asset_id")):
                    raise ValueError("remote action requires distinct enrolled target assets")
                vantage = item["source_asset_id"] if item["operation"] == "remote_connection" else item["target_asset_id"]
                if item["asset_id"] != vantage:
                    raise ValueError("remote observation is not from the stated native vantage")
                binding = tuple(item[k] for k in ("source_asset_id", "target_asset_id", "auth_session_id"))
                if item["connection_id"] in connections and connections[item["connection_id"]] != binding:
                    raise ValueError("conflicting native connection binding")
                connections[item["connection_id"]] = binding
            elif remote_fields & set(item):
                raise ValueError("local action cannot assert remote bindings")
            process_key = (item["asset_id"], item["boot_id"], item["process_ref"])
            if process_key in processes and processes[process_key] != item["session_id"]:
                raise ValueError("conflicting native process/session binding")
            processes[process_key] = item["session_id"]
            instant = _finite(item["occurred_epoch"], "occurred_epoch")
            if not origin <= instant <= receipt:
                raise ValueError("native event time is outside its declared run/capture interval")
            native_key = (sensor, item["boot_id"], item["native_record_id"])
            if item["event_id"] in event_ids or native_key in native_ids:
                raise ValueError("replayed or conflicting native record")
            event_ids.add(item["event_id"]); native_ids.add(native_key)
            facts.append({**item, "occurred_s": instant - origin,
                          "evidence_ref": f'{digest}:{sensor}:{item["native_record_id"]}'})
    policy_hash = hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()
    return NativeEvidenceSnapshot(facts, policy_hash, hashlib.sha256(raw_manifest).hexdigest(), origin, _token=_NATIVE_SNAPSHOT_TOKEN)


class NativeOutcomeHistory:
    """Bounded, received-time evidence for one evaluator invocation.

    Observe admitted rows in received-time order, including rows whose model
    candidate is not q3/q4. Facts stay outside feature events. This is neither
    a snapshot search nor persistent CLI state: separate calls must replay the
    admitted input prefix; consumed-anchor protection also remains per call.
    Cross-entity history is usable only through an exact native remote join.
    """
    MAX_FACTS = 16384

    def __init__(self, profile, snapshot):
        self._profile = profile
        policy = _native_policy(profile)
        self._snapshot = snapshot
        self._policy_hash = hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest() if policy else None
        if snapshot is not None and (not isinstance(snapshot, NativeEvidenceSnapshot) or snapshot.policy_hash != self._policy_hash):
            raise ValueError("native history snapshot policy mismatch")
        self._max_age = float(policy["max_age_s"]) if policy else 0.
        self._facts = {}
        self._last_received = None

    def observe(self, record):
        """Retain only exact pinned facts with a validated received projection."""
        if not record.get("native_observations"):
            return
        # Keep this class safe for direct callers, too. Runtime performs the
        # same batch admission before vectorization, before creating history.
        validate_native_windows([record])
        admit_native_windows([record], self._profile, self._snapshot)
        if self._snapshot is None or self._policy_hash is None:
            return
        family = record.get("family_id")
        if not _native_text(family):
            raise ValueError("native history requires an explicit entity")
        cutoff = self.received_cutoff(record)
        if self._last_received is not None and cutoff < self._last_received:
            raise ValueError("native history rows must follow received-time order")
        self._last_received = cutoff
        self._facts = {key: entry for key, entry in self._facts.items()
                       if 0 <= cutoff-entry[1]["occurred_s"] <= self._max_age}
        events = {event["event_id"]: event for event in record["events"]}
        for item in record["native_observations"]:
            fact = self._snapshot.by_event[item["event_id"]]
            receipt = _finite(events[item["event_id"]].get("received_s"), "native received_s")
            if receipt < fact["occurred_s"]:
                raise ValueError("native receipt precedes its observation")
            prior = self._facts.get(fact["evidence_ref"])
            if prior is not None and prior[0] != family:
                raise ValueError("native history cannot rebind an event to another entity")
            if 0 <= cutoff-fact["occurred_s"] <= self._max_age:
                # Re-delivery never moves the original receipt forward.
                self._facts[fact["evidence_ref"]] = (family, fact, min(receipt, prior[2]) if prior else receipt)
        if len(self._facts) > self.MAX_FACTS:
            raise ValueError("native history evidence capacity exceeded")

    @staticmethod
    def received_cutoff(record):
        """Latest actual receipt; never moved by a later decision time."""
        return max((_finite(event.get("received_s"), "native received_s")
                    for event in record.get("events", [])), default=0.)

    @staticmethod
    def decision_cutoff(record, decision_time_s=None):
        """Use a supplied later decision time for age, never for new receipts."""
        received = NativeOutcomeHistory.received_cutoff(record)
        if decision_time_s is None:
            return received
        decision = _finite(decision_time_s, "native decision_time_s")
        if decision < received or decision < 0 or record.get("clock_domain") != "run_relative":
            raise ValueError("native decision time must follow receipts in the same explicit clock domain")
        return decision

    def supports(self, record, anchor, snapshot, *, decision_time_s=None):
        if snapshot is not self._snapshot:
            raise ValueError("native history belongs to another snapshot")
        received_cutoff = self.received_cutoff(record)
        cutoff = self.decision_cutoff(record, decision_time_s)
        remote_keys = ("source_asset_id", "target_asset_id", "connection_id", "auth_session_id")
        remote = anchor["operation"] == "remote_session_open"
        return [fact for family, fact, receipt in self._facts.values()
                if receipt <= received_cutoff and 0 <= cutoff-fact["occurred_s"] <= self._max_age
                and (family == record.get("family_id") or remote and
                     all(fact.get(key) == anchor.get(key) for key in remote_keys))]


def assess_native_outcomes(record, state, profile, snapshot, consumed, *, history=None, decision_time_s=None):
    """q3/q4 and optional q5 collection prerequisites, never an attack label.

    evaluate_windows admits ALL native observations before vectorization. This
    later outcome gate is not the input/source authorization boundary.
    """
    policy = _native_policy(profile)
    collection_required = profile.get("collection_outcome_contract")==COLLECTION_CONTRACT and state==5
    result = {"required": policy is not None and (state in (3, 4) or collection_required), "applicable": True,
              "policy_id": policy["policy_id"] if policy else None, "reasons": [], "evidence_refs": []}
    if not result["required"]:
        return result
    if snapshot is None:
        return {**result, "applicable": False, "reasons": [f"missing_native_outcome:q{state}", "missing_native_snapshot"]}
    expected_hash = hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()
    if not isinstance(snapshot, NativeEvidenceSnapshot) or snapshot.policy_hash != expected_hash:
        raise ValueError("native snapshot does not match the enrolled deployment policy")
    if history is not None and not isinstance(history, NativeOutcomeHistory):
        raise ValueError("native history requires admitted received observations")
    if record.get("clock_domain") != "run_relative":
        return {**result, "applicable": False, "reasons": ["native_outcome_clock_domain_unknown"]}
    if record.get("run_start_epoch")!=snapshot.run_start_epoch:
        return {**result,"applicable":False,"reasons":["native_snapshot_run_origin_mismatch"]}
    observations={item["event_id"]:canonical_native_observation(item) for item in record.get("native_observations",[])}
    max_age = float(policy["max_age_s"])
    matches, replay = [], False
    for event in record.get("events", []):
        fact = snapshot.by_event.get(event["event_id"])
        if fact is None:
            continue
        observed=observations.get(event["event_id"])
        if observed is None:
            return {**result,"applicable":False,"reasons":["missing_native_observation_metadata"]}
        pinned=canonical_native_observation({key:fact[key] for key in NATIVE_REQUIRED|NATIVE_REMOTE if key in fact})
        if observed!=pinned:
            return {**result,"applicable":False,"reasons":["native_outcome_provenance_mismatch"]}
        target = fact.get("target_asset_id", fact["asset_id"])
        if any(event.get(key) != fact.get(key) for key in ("source", "operation", "result", "session_id")) or event.get("target") != target or abs(event["occurred_s"] - fact["occurred_s"]) > 1e-6:
            return {**result, "applicable": False, "reasons": ["native_outcome_event_mismatch"]}
        if fact["evidence_ref"] in consumed:
            replay = True
        else:
            matches.append(fact)
    if replay:
        return {**result, "applicable": False, "reasons": ["replayed_native_outcome"]}
    anchor_operation = {3:"discovery_action",4:"remote_session_open",5:"collection_action"}[state]
    missing_reason = {3:"missing_native_discovery_anchor",4:"missing_native_remote_session",5:"missing_native_collection_anchor"}[state]
    anchors = [fact for fact in matches if fact["operation"] == anchor_operation]
    missing = {missing_reason} if not anchors else set()
    cutoff = NativeOutcomeHistory.decision_cutoff(record, decision_time_s)
    for anchor in anchors:
        if cutoff - anchor["occurred_s"] > max_age:
            missing.add("stale_native_outcome")
            continue
        # A pinned snapshot proves provenance, not that a fact has already
        # reached this evaluator. Current facts or explicitly observed history
        # are the only causal support; anchors always come from this row.
        candidates = matches + (history.supports(record, anchor, snapshot, decision_time_s=decision_time_s) if history is not None else [])
        recent = [fact for fact in candidates if 0 <= anchor["occurred_s"] - fact["occurred_s"] <= max_age
                  and 0 <= cutoff-fact["occurred_s"] <= max_age]
        if state in (3, 5):
            supports = [fact for fact in recent if fact["operation"] == "execution_context" and fact["result"] == "success" and
                        all(fact[key] == anchor[key] for key in ("asset_id", "boot_id", "process_ref", "session_id"))]
            proof = [supports[0], anchor] if supports else []
            if not proof:missing.add("missing_native_execution_context")
            if state==5 and anchor["result"]!="success":
                proof=[];missing.add("native_collection_not_successful")
        else:
            joined = [fact for fact in recent if fact["result"] == "success" and
                      all(fact.get(key) == anchor[key] for key in ("source_asset_id", "target_asset_id", "connection_id", "auth_session_id"))]
            connection = [fact for fact in joined if fact["operation"] == "remote_connection"]
            authentication = [fact for fact in joined if fact["operation"] == "remote_authentication" and
                              all(fact[key] == anchor[key] for key in ("boot_id", "process_ref", "session_id"))]
            proof = [connection[0], authentication[0], anchor] if anchor["result"] == "success" and connection and authentication else []
            if not connection:missing.add("missing_native_remote_connection")
            if not authentication:missing.add("missing_native_remote_authentication")
            if anchor["result"] != "success":missing.add("native_remote_session_not_opened")
        if proof:
            consumed.add(anchor["evidence_ref"])
            return {**result, "evidence_refs": [fact["evidence_ref"] for fact in proof],
                    "snapshot_sha256": snapshot.snapshot_hash,
                    "interpretation": "audited local collection only; no proof of remote delivery, exfiltration or attack intent"
                        if state==5 else "native outcome prerequisites only; not proof of attack intent or compromise"}
    return {**result, "applicable": False, "reasons": [f"missing_native_outcome:q{state}"]+sorted(missing)}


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
