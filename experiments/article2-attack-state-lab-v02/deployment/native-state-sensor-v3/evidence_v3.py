"""New native-V3 kernel/source admission, independent of V1/V2 observers.

Only a complete externally pinned root acquisition series can mint the sealed
batch accepted by this deterministic OFFLINE observer. Source/clock/custody
fixtures are software tests, not live Linux audit evidence. Physical actor or
benign intent is never inferred from a session, certificate or permit alone.
"""
from __future__ import annotations

import base64
from collections import defaultdict
import ipaddress
import math
from pathlib import Path
import re
import shlex
import ssl

import contract_v3 as c
import producer_v3 as p
import capture_v3 as capture

KIND="native_delegated_positive_proof_complete_event_v3a"
ENROLLMENT_KIND="protected_native_delegated_positive_admission_v3a"
KERNEL_PROOF_CONTRACT=capture.KERNEL_PROOF_CONTRACT
_TOKEN=object()
_MODULE_SHA=c.sha(Path(__file__).read_bytes())
_SOURCE_PINS=capture.source_pins()
AUDIT_UNCERTAINTY=.011
SYSCALLS={0:"read",42:"connect",43:"accept",59:"execve",63:"uname",257:"openat",288:"accept4"}
AUDIT=re.compile(r"^(?:node=[^\s]+\s+)?type=(\w+)\s+msg=audit\((\d+\.\d+):(\d+)\):\s*(.*)")


class AdmissionError(ValueError):pass
def need(ok,reason):
    if not ok:raise AdmissionError(reason)
def closed(value,fields):need(isinstance(value,dict) and set(value)==set(fields),"closed_native_v3_schema_required")
def epoch(value):
    need(type(value)in(int,float) and math.isfinite(value) and value>=0,"finite_reference_epoch_required")
    return float(value)
def integer(value,minimum=0):need(type(value)is int and value>=minimum,"strict_nonnegative_integer_required");return value
def digest(value):need(isinstance(value,str) and c.HEX64.fullmatch(value),"explicit_sha256_required");return value


class _Protected:
    __slots__=("_raw","_digest","_token")
    def __init__(self,value,*,_token=None):
        need(_token is _TOKEN,"protected_native_v3_factory_required")
        raw=c.canonical(value)
        object.__setattr__(self,"_raw",raw);object.__setattr__(self,"_digest",c.sha(raw));object.__setattr__(self,"_token",_TOKEN)
    def __setattr__(self,name,value):raise AttributeError("immutable native V3 proof")
    def authorized_record(self):
        need(self._token is _TOKEN and c.sha(self._raw)==self._digest and c.sha(Path(__file__).read_bytes())==_MODULE_SHA
             and capture.source_pins()==_SOURCE_PINS,"native_v3_proof_or_reviewed_source_modified")
        p.authz_module()
        return c.strict_json(self._raw)


class NativeV3Enrollment(_Protected):pass
class VerifiedNativeV3Series(_Protected):pass
class AdmittedNativeDelegatedEventV3(_Protected):pass


def verify_enrollment(profile,*,expected_profile_sha256):
    digest(expected_profile_sha256);need(c.sha(c.canonical(profile))==expected_profile_sha256,"protected_native_v3_profile_pin_mismatch")
    config=profile.get("native_delegated_admission_v3") if isinstance(profile,dict) else None
    closed(config,{"schema_version","kind","kernel_proof_contract","run_id","reference_clock_id","run_origin_epoch","observer_epoch_id","provider_sha256","source_sha256","sources","max_events","max_bytes"})
    need(type(config["schema_version"])is int and config["schema_version"]==3 and config["kind"]==ENROLLMENT_KIND
         and config["kernel_proof_contract"]==KERNEL_PROOF_CONTRACT,"new_native_positive_v3a_enrollment_required")
    need(config["provider_sha256"]==_MODULE_SHA and config["source_sha256"]==capture.source_pins(),"new_native_v3_source_pin_mismatch")
    for key in("run_id","reference_clock_id"):
        need(isinstance(config[key],str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",config[key]),"explicit_run_reference_clock_required")
    p._uuid(config["observer_epoch_id"]);epoch(config["run_origin_epoch"])
    sources=config["sources"];need(isinstance(sources,dict) and sources and set(sources)<=set(c.ASSETS),"bounded_native_v3_asset_enrollment_required")
    fields={"asset_id","boot_id","producer_id","context_enrollment_raw_sha256","source_sha256","audit_device","audit_inode","audit_start_offset","source_start_epoch","python_executable_sha256","issuer_id","public_key_sha256"}
    for asset,source in sources.items():
        closed(source,fields);need(source["asset_id"]==asset and source["source_sha256"]==config["source_sha256"],"source_asset_or_pins_differ")
        p._uuid(source["boot_id"]);p._uuid(source["producer_id"])
        for name in("context_enrollment_raw_sha256","python_executable_sha256","public_key_sha256"):digest(source[name])
        for name in("audit_device","audit_start_offset"):integer(source[name])
        integer(source["audit_inode"],1);epoch(source["source_start_epoch"])
        # source_start_epoch is RAW per-server time. Its relation to the
        # reference run origin is checked only with independent clock bounds.
    need(0<integer(config["max_events"])<=100000 and 0<integer(config["max_bytes"])<=128*1024*1024,"native_v3_capacity_invalid")
    return NativeV3Enrollment({"profile":profile,"profile_sha256":expected_profile_sha256},_token=_TOKEN)


def reader_query(enrollment,asset):
    need(type(enrollment)is NativeV3Enrollment,"protected_native_v3_enrollment_required")
    source=enrollment.authorized_record()["profile"]["native_delegated_admission_v3"]["sources"][asset]
    return {key:value for key,value in source.items() if key not in {"issuer_id","public_key_sha256"}}


def acquisition_receipt(raw,receipt,config,asset,boot,kind):
    value=c.strict_json(receipt)
    closed(value,{"schema_version","kind","asset_id","boot_id","reference_clock_id","sha256","bytes","reference_before_epoch","reference_received_epoch","qpc_duration_ns"})
    need(type(value["schema_version"])is int and value["schema_version"]==3 and value["kind"]==kind and value["asset_id"]==asset and value["boot_id"]==boot
         and value["reference_clock_id"]==config["reference_clock_id"] and value["sha256"]==c.sha(raw) and integer(value["bytes"])==len(raw),"actual_native_v3_first_receipt_required")
    before,received=epoch(value["reference_before_epoch"]),epoch(value["reference_received_epoch"])
    need(before<=received and abs(received-before-integer(value["qpc_duration_ns"])/1e9)<=.05,"reference_acquisition_clock_discontinuity")
    return received


def clock_capsule(raw,receipt,config,asset,boot):
    value=c.strict_json(raw)
    closed(value,{"schema_version","asset_id","boot_id","method","samples","valid_raw_start_epoch","valid_raw_end_epoch"})
    need(type(value["schema_version"])is int and value["schema_version"]==1 and value["asset_id"]==asset and value["boot_id"]==boot
         and value["method"]=="reference-bracketed-native-clock","independent_native_v3_clock_required")
    received=acquisition_receipt(raw,receipt,config,asset,boot,"independent_native_v3_clock_acquisition")
    samples=value["samples"];need(isinstance(samples,list) and 2<=len(samples)<=32,"bounded_bracketing_clock_samples_required")
    lower=[];upper=[];points=[];previous=None
    for sample in samples:
        closed(sample,{"reference_before_epoch","native_epoch","reference_after_epoch"})
        before,native,after=[epoch(sample[k]) for k in("reference_before_epoch","native_epoch","reference_after_epoch")]
        need(0<=after-before<=.25 and after<=received and (previous is None or previous<=before),"clock_samples_future_uncertain_or_reordered")
        previous=after;lower.append(before-native);upper.append(after-native);points.append(native)
    start,end=epoch(value["valid_raw_start_epoch"]),epoch(value["valid_raw_end_epoch"])
    lo,hi=max(lower),min(upper)
    need(lo<=hi and min(points)<=start<=end<=max(points) and end-start<=300,"clock_step_or_unbracketed_native_v3_source")
    return {"start":start,"end":end,"offset":(lo+hi)/2,"uncertainty":(hi-lo)/2,"available":received,"sha256":c.sha(raw),"receipt_sha256":c.sha(receipt)}


def parse_audit_records(raw,absolute_start_offset=0):
    """Original complete disk-log LINES, not a claim of whole-event closure.

    Ordinary auditd deliberately omits EOE from audit.log. Positive operation
    proofs select their exact required records; no EOE is synthesized here.
    """
    integer(absolute_start_offset);records=[];offset=0
    for line in raw.splitlines(keepends=True):
        start=offset;offset+=len(line)
        if not line.endswith(b"\n"):continue
        text=line.decode("utf-8");found=AUDIT.search(text)
        if not found:continue
        kind,when,serial,body=found.groups();fields={}
        for token in shlex.split(body.split("\x1d",1)[0]):
            if "=" in token:
                name,value=token.split("=",1)
                need(name not in fields,"duplicate_kernel_audit_field");fields[name]=value
        records.append({"type":kind,"fields":fields,"raw":text.rstrip("\n"),"start":start,"end":offset,
            "absolute_start":absolute_start_offset+start,"absolute_end":absolute_start_offset+offset,"raw_sha256":c.sha(line),
            "audit_epoch_text":when,"audit_serial":int(serial)})
    return records


def parse_audit(raw,absolute_start_offset=0):
    """Positive SYSCALL candidates; required companions may still be pending."""
    groups=defaultdict(list)
    for record in parse_audit_records(raw,absolute_start_offset):groups[(record["audit_epoch_text"],record["audit_serial"])].append(record)
    output=[]
    for (when,serial),records in groups.items():
        calls=[r["fields"] for r in records if r["type"]=="SYSCALL"]
        relevant=any(call.get("key")==capture.AUDIT_KEY for call in calls)
        if not relevant:continue
        need(len(calls)==1,"conflicting_or_duplicate_native_v3a_SYSCALL")
        call=calls[0]
        if call.get("arch")!="c000003e" or call.get("key")!=capture.AUDIT_KEY:continue
        for kind in("EXECVE","SOCKADDR"):
            need(sum(record["type"]==kind for record in records)<=1,"conflicting_or_duplicate_native_v3a_"+kind)
        paths=[record["fields"] for record in records if record["type"]=="PATH"]
        items=[path["item"] for path in paths if "item"in path]
        need(len(items)==len(set(items)) and len({c.canonical(path)for path in paths})==len(paths),"conflicting_or_duplicate_native_v3a_PATH")
        need(sum(path.get("name")==str(c.FIXTURE)for path in paths)<=1,"conflicting_native_v3a_fixed_PATH")
        try:
            output.append({"id":f"audit-v3a:{when}:{serial}","epoch":epoch(float(when)),"serial":int(serial),
                "syscall":SYSCALLS[int(call["syscall"])],"pid":int(call["pid"]),"uid":int(call["uid"]),"success":call.get("success")=="yes",
                "exit":int(call["exit"]),"call":call,"records":records,"start":min(r["start"] for r in records),"end":max(r["end"] for r in records)})
        except KeyError:continue
    return output


def sockaddr(audit):
    items=[row["fields"].get("saddr") for row in audit["records"] if row["type"]=="SOCKADDR"]
    if len(items)!=1:return None
    try:
        raw=bytes.fromhex(items[0])
        if len(raw)<8 or raw[:2]!=b"\x02\x00":return None
        return str(ipaddress.IPv4Address(raw[4:8])),int.from_bytes(raw[2:4],"big")
    except (TypeError,ValueError):return None


def journal_event(row,context,transport):
    for key in("__CURSOR","__REALTIME_TIMESTAMP","_BOOT_ID","_PID","_UID","_SYSTEMD_UNIT","SYSLOG_IDENTIFIER","MESSAGE"):
        need(isinstance(row.get(key),str) and row[key],"actual_native_journal_credentials_required")
    need(row["_SYSTEMD_UNIT"]==c.UNIT and row["SYSLOG_IDENTIFIER"]==c.IDENTIFIER and int(row["_UID"])==transport["uid"],"new_native_v3_unit_uid_identifier_required")
    envelope=c.strict_json(row["MESSAGE"])
    closed(envelope,{"schema_version","producer","asset_id","producer_id","enrollment_canonical_sha256","worker_sequence","native","registry_reference","authenticator","operation_observation","producer_assessment","selected_outgoing_certificate_sha256"})
    need(type(envelope["schema_version"])is int and envelope["schema_version"]==3 and envelope["producer"]==c.PRODUCER
         and envelope["asset_id"]==context["asset_id"] and envelope["producer_id"]==context["producer_id"]
         and envelope["enrollment_canonical_sha256"]==c.sha(c.canonical(context)),"new_native_v3_envelope_not_enrolled")
    integer(envelope["worker_sequence"],1);event=envelope["native"]
    base={"schema_version","producer","boot_id","pid","start_ticks","process_ref","session_id","operation","result","occurred_epoch","monotonic_ns","socket"}
    need(isinstance(event,dict) and base<=set(event) and type(event["schema_version"])is int and event["schema_version"]==3 and event["producer"]==c.PRODUCER
         and event["operation"]in p.OPERATIONS and event["result"]in{"success","failure"},"actual_new_native_v3_record_required")
    times={"started_epoch","completed_epoch","started_monotonic_ns","completed_monotonic_ns"}
    extras={"authentication":{"peer_certificate_sha256","tls_version"} if event["result"]=="success" else {"reason"},"execution_context":set(),
        "session_open":{"connection_id","auth_session_id"},"discovery_action":times|{"discovery","inventory"},
        "remote_connection":{"remote_socket","connection_id","auth_session_id","target_asset_id","connect_started_epoch","connect_completed_epoch"},
        "fixture_read":times|{"fixture"},"response_queued":{"application_bytes_queued","transport_delivery_proven"}}
    need(set(event)==base|extras[event["operation"]],"closed_native_v3_fact_fields_required")
    integer(event["pid"],1);integer(event["start_ticks"],1);integer(event["monotonic_ns"],1)
    need(event["pid"]==int(row["_PID"]) and event["process_ref"]==f'{event["pid"]}:{event["start_ticks"]}'
         and event["boot_id"]==context["source_boot_id"] and event["boot_id"].replace("-","")==row["_BOOT_ID"].replace("-","")
         and isinstance(event["session_id"],str) and c.HEX64.fullmatch(event["session_id"]),"actual_native_v3_pid_start_boot_sid_mismatch")
    need(0<=int(row["__REALTIME_TIMESTAMP"])/1e6-epoch(event["occurred_epoch"])<=10,"native_v3_journal_time_outside_source_delay")
    channel=event["socket"];closed(channel,{"client","server"})
    client,server=channel["client"],channel["server"]
    need(isinstance(client,list) and len(client)==2 and isinstance(server,list) and server==[c.ASSETS[context["asset_id"]],c.PORT],"actual_native_v3_socket_required")
    integer(client[1],1);need(client[1]<65536,"bounded_native_peer_port_required");ipaddress.IPv4Address(client[0]);c.connection_id(client,server)
    return envelope,event


def _snapshot(raw,receipt,config,asset):
    source=config["sources"][asset];value=c.strict_json(raw)
    fields={"schema_version","kind","kernel_proof_contract","asset_id","boot_id","producer_id","source_start_epoch","read_started_epoch","read_completed_epoch",
        "read_started_monotonic_ns","read_completed_monotonic_ns","clock_ticks","audit_device","audit_inode","audit_start_offset","audit_end_offset",
        "audit_status_before","audit_status_after","audit_file_custody_before","audit_file_custody_after","listener_binding","custody","registry_reference","outgoing_certificates","files_base64"}
    closed(value,fields)
    need(type(value["schema_version"])is int and value["schema_version"]==3 and value["kind"]==capture.KIND and value["kernel_proof_contract"]==KERNEL_PROOF_CONTRACT and value["asset_id"]==asset
         and value["boot_id"]==source["boot_id"] and value["producer_id"]==source["producer_id"],"new_native_v3_root_source_required")
    for key in("source_start_epoch","audit_device","audit_inode","audit_start_offset"):
        need(value[key]==source[key],"native_v3_root_baseline_differs")
    start,end=epoch(value["read_started_epoch"]),epoch(value["read_completed_epoch"])
    need(source["source_start_epoch"]<=start<=end<=source["source_start_epoch"]+120
         and abs(end-start-(integer(value["read_completed_monotonic_ns"])-integer(value["read_started_monotonic_ns"]))/1e9)<=.05,"native_v3_capture_time_discontinuity")
    integer(value["clock_ticks"],1)
    encoded=value["files_base64"];need(isinstance(encoded,dict),"native_v3_raw_inventory_required")
    expected={"context-enrollment.json","native-transport.json","signed-registry.json","issuer.pub","journal.jsonl","audit.log"}
    need(expected<=set(encoded) and all(name in expected or re.fullmatch(r"outgoing-cert-\d\d.pem",name) for name in encoded),"closed_native_v3_raw_inventory_required")
    try:files={name:base64.b64decode(text,validate=True) for name,text in encoded.items()}
    except (TypeError,ValueError):raise AdmissionError("original_native_v3_bytes_required") from None
    need(all(len(data)<=capture.MAX_FILE for data in files.values()) and sum(map(len,files.values()))<=16*1024*1024,"bounded_native_v3_source_required")
    need(c.sha(files["context-enrollment.json"])==source["context_enrollment_raw_sha256"],"native_v3_context_raw_pin_differs")
    context=p.validate_enrollment(c.strict_json(files["context-enrollment.json"]))
    transport=c.validate_config(c.strict_json(files["native-transport.json"]))
    need(context["producer_id"]==source["producer_id"] and context["source_boot_id"]==source["boot_id"] and context["asset_id"]==asset
         and context["issuer_id"]==source["issuer_id"] and context["public_key_sha256"]==source["public_key_sha256"]
         and context["transport_sha256"]==c.sha(files["native-transport.json"]) and transport["asset_id"]==asset,"native_v3_context_transport_authority_differs")
    registry=p.authz_module().verify_registry(files["signed-registry.json"],files["issuer.pub"],expected_issuer=source["issuer_id"],expected_public_key_sha256=source["public_key_sha256"])
    need(value["registry_reference"]==p.registry_reference(registry),"native_v3_actual_registry_reference_differs")
    paths={name:(str(c.CODE/name),digest_) for name,digest_ in source["source_sha256"].items()}
    for unit in(c.UNIT,"lab02-native-capture-v3.service"):paths[unit]=("/etc/systemd/system/"+unit,source["source_sha256"][unit])
    paths.update({"authz_context.py":("/opt/lab02/authz_context.py",p.AUTHZ_SHA),
        "context-enrollment.json":(str(p.CONFIG),c.sha(files["context-enrollment.json"])),"native-transport.json":(str(c.CONFIG),c.sha(files["native-transport.json"])),
        "signed-registry.json":(str(p.REGISTRY),c.sha(files["signed-registry.json"])),"issuer.pub":(str(p.PUBLIC_KEY),c.sha(files["issuer.pub"])),
        "fixture":(str(c.FIXTURE),transport["fixture_sha256"]),"python_executable":(transport["python_executable"],source["python_executable_sha256"])})
    outgoing=[]
    for index,entry in enumerate(context["outgoing_credentials"]):
        name="outgoing-cert-%02d.pem"%index
        need(name in files,"actual_outgoing_public_certificate_required")
        try:fingerprint=c.sha(ssl.PEM_cert_to_DER_cert(files[name].decode("ascii")))
        except (UnicodeError,ValueError):raise AdmissionError("actual_outgoing_certificate_format_invalid") from None
        need(fingerprint==entry["certificate_sha256"],"actual_outgoing_tls_mapping_differs")
        paths[name]=(entry["certificate_path"],c.sha(files[name]));outgoing.append({"peer_certificate_sha256":entry["peer_certificate_sha256"],"certificate_sha256":fingerprint,"artifact":name})
    need(value["outgoing_certificates"]==outgoing and set(files)==expected|{item["artifact"] for item in outgoing},"outgoing_public_inventory_differs")
    custody=value["custody"];need(isinstance(custody,dict) and set(custody)==set(paths),"complete_native_v3_root_custody_required")
    for name,item in custody.items():
        closed(item,{"path","uid","gid","mode","device","inode","nlink","bytes","sha256"})
        need(item["path"]==paths[name][0] and item["sha256"]==paths[name][1] and integer(item["uid"])==0
             and integer(item["mode"])&0o022==0 and integer(item["nlink"])==1 and integer(item["inode"],1)>0,"native_v3_protected_file_custody_differs")
        for key in("gid","device","bytes"):integer(item[key])
        if name in files:need(item["bytes"]==len(files[name]),"native_v3_custody_byte_count_differs")
    need(not custody["fixture"]["mode"]&0o222,"native_v3_fixture_must_be_immutable")
    binding=value["listener_binding"]
    closed(binding,{"boot_id","pid","start_ticks","process_ref","uid","python_executable","argv","invocation_id"})
    need(binding["boot_id"]==source["boot_id"] and integer(binding["pid"],1)>0 and integer(binding["start_ticks"],1)>0
         and binding["process_ref"]==f'{binding["pid"]}:{binding["start_ticks"]}' and binding["uid"]==transport["uid"]
         and binding["python_executable"]==transport["python_executable"]
         and binding["argv"]==["/usr/bin/python3","-B",str(c.CODE/"native_service_v3.py"),"serve"]
         and isinstance(binding["invocation_id"],str) and re.fullmatch(r"[0-9a-f]{32}",binding["invocation_id"]),"actual_native_v3_listener_binding_required")
    need(integer(value["audit_end_offset"])>=source["audit_start_offset"] and value["audit_end_offset"]-source["audit_start_offset"]==len(files["audit.log"]),"actual_native_v3_audit_slice_required")
    audit_custodies=[]
    for item in(value["audit_file_custody_before"],value["audit_file_custody_after"]):
        closed(item,{"path","uid","gid","mode","device","inode","nlink","size","file_type"})
        need(item["path"]=="/var/log/audit/audit.log" and item["file_type"]=="regular" and integer(item["uid"])==0
             and integer(item["mode"])&0o022==0 and integer(item["nlink"])==1 and item["device"]==source["audit_device"] and item["inode"]==source["audit_inode"]
             and integer(item["size"])>=value["audit_end_offset"],"actual_native_v3_audit_file_custody_required")
        integer(item["gid"]);audit_custodies.append(item)
    need(all(audit_custodies[0][k]==audit_custodies[1][k] for k in audit_custodies[0] if k!="size")
         and audit_custodies[0]["size"]==value["audit_end_offset"]<=audit_custodies[1]["size"],"native_v3_audit_custody_changed")
    for status in(value["audit_status_before"],value["audit_status_after"]):
        need(isinstance(status,dict) and status.get("enabled")=="1" and status.get("lost")=="0" and status.get("backlog")=="0" and int(status.get("pid","0"))>0,"native_v3_audit_loss_backlog_or_unavailable")
    received=acquisition_receipt(raw,receipt,config,asset,source["boot_id"],capture.RECEIPT_KIND)
    need(files["journal.jsonl"]==b"" or files["journal.jsonl"].endswith(b"\n"),"native_v3_Journal_tail_unavailable")
    rows=[];seen=set();sequences={}
    for line in files["journal.jsonl"].splitlines():
        need(0<len(line)<=p.MAX_RECORD,"native_v3_Journal_row_capacity")
        row=c.strict_json(line);envelope,event=journal_event(row,context,transport);cursor=row["__CURSOR"]
        need(cursor not in seen,"repeated_native_v3_Journal_cursor");seen.add(cursor)
        key=event["process_ref"]
        need(envelope["worker_sequence"]==sequences.get(key,0)+1,"native_v3_worker_sequence_gap_or_replay");sequences[key]=envelope["worker_sequence"]
        need(source["source_start_epoch"]<=event["occurred_epoch"]<=end and int(row["__REALTIME_TIMESTAMP"])/1e6<=end+.001,"native_v3_Journal_outside_acquired_prefix")
        rows.append({"row":row,"envelope":envelope,"native":event,"journal_sha256":c.sha(line),"raw_receipt_epoch":received,"capture_sha256":c.sha(raw),"receipt_sha256":c.sha(receipt),
            "capture_raw_start_epoch":source["source_start_epoch"],"capture_raw_read_start_epoch":start,"capture_raw_end_epoch":end,
            "root_reference_before_epoch":epoch(c.strict_json(receipt)["reference_before_epoch"])})
    return {"snapshot":value,"files":files,"context":context,"transport":transport,"registry":registry,"rows":rows,
        "audits":parse_audit(files["audit.log"],source["audit_start_offset"]),"audit_records":parse_audit_records(files["audit.log"],source["audit_start_offset"]),"received":received}


def _matching(audits,event,transport,operation,start,end):
    return [item for item in audits if item["pid"]==event["pid"] and item["uid"]==transport["uid"] and item["call"].get("exe")==transport["python_executable"]
            and item["success"] and item["syscall"]==operation and start-AUDIT_UNCERTAINTY-1e-6<=item["epoch"]<=end+1e-6]


def _positive_subset(audit,companions=()):
    """Exact required positive records; unused later rows cannot change proof."""
    selected=[record for record in audit["records"]if record["type"]=="SYSCALL"]+list(companions)
    need(len([record for record in selected if record["type"]=="SYSCALL"])==1,"one_positive_SYSCALL_required")
    return {**audit,"records":selected,"start":min(record["start"]for record in selected),"end":max(record["end"]for record in selected)}


def _kernel_proofs(detail,state):
    """Actual new argv/startticks, listener accept and operation syscall proofs."""
    event=detail["native"];transport=state["transport"];audits=state["audits"];snapshot=state["snapshot"]
    age=event["monotonic_ns"]/1e9-event["start_ticks"]/snapshot["clock_ticks"]
    implied=event["occurred_epoch"]-age
    candidates=[]
    for item in _matching(audits,event,transport,"execve",implied-.25,implied+.25):
        args=[row["fields"] for row in item["records"] if row["type"]=="EXECVE"]
        if len(args)!=1:continue
        argv=args[0]
        if (argv.get("argc")=="5" and argv.get("a0")==transport["python_executable"] and argv.get("a1")==str(c.CODE/"native_service_v3.py")
                and argv.get("a2")=="worker" and argv.get("a3")=="--fd" and str(argv.get("a4","")).isdigit()):
            candidates.append((_positive_subset(item,[record for record in item["records"]if record["type"]=="EXECVE"]),int(argv["a4"])))
    need(0<=age<=c.SESSION_SECONDS+3 and len(candidates)==1,"pending_exact_native_v3_exec_start_proof")
    execution,fd=candidates[0];listener=snapshot["listener_binding"]
    need(execution["call"].get("ppid")==str(listener["pid"]),"pending_actual_native_v3_listener_parent")
    accepts=[_positive_subset(item,[record for record in item["records"]if record["type"]=="SOCKADDR"]) for item in audits if item["pid"]==listener["pid"] and item["uid"]==transport["uid"] and item["call"].get("exe")==transport["python_executable"]
        and item["success"] and item["syscall"]in{"accept","accept4"} and item["exit"]==fd and fd>=3 and sockaddr(item)==tuple(event["socket"]["client"])
        and item["serial"]<execution["serial"] and _positive_subset(item,[record for record in item["records"]if record["type"]=="SOCKADDR"])["end"]<=execution["start"]
        and item["epoch"]<=execution["epoch"]+AUDIT_UNCERTAINTY]
    need(len(accepts)==1,"pending_actual_native_v3_accepted_socket")
    proofs=[execution,accepts[0]];operation=event["operation"]
    if operation in{"discovery_action","fixture_read"}:
        start,end=epoch(event["started_epoch"]),epoch(event["completed_epoch"])
        mono_start,mono_end=integer(event["started_monotonic_ns"],1),integer(event["completed_monotonic_ns"],1)
        need(0<=end-start<=1 and 0<=mono_end-mono_start<=1e9 and abs((end-start)-(mono_end-mono_start)/1e9)<=.05
             and end<=event["occurred_epoch"]<=end+.5,"invalid_native_v3_action_interval")
        if operation=="discovery_action":
            calls=_matching(audits,event,transport,"uname",start,end)
            need(event["discovery"]=="uname" and len(calls)==1,"pending_actual_native_v3_uname")
            proofs+=[_positive_subset(item)for item in calls]
        else:
            fixture=event["fixture"];closed(fixture,{"path","device","inode","fd","bytes_read","sha256"})
            need(fixture["path"]==str(c.FIXTURE) and fixture["sha256"]==transport["fixture_sha256"] and 0<integer(fixture["bytes_read"])<=c.MAX_FIXTURE,"invalid_native_v3_fixed_fixture")
            for key in("device","inode","fd"):integer(fixture[key])
            actual=state["snapshot"]["custody"]["fixture"]
            need(fixture["device"]==actual["device"] and fixture["inode"]==actual["inode"] and fixture["bytes_read"]==actual["bytes"],"native_v3_fixture_object_differs_from_root_custody")
            device=fixture["device"];major=((device>>8)&0xfff)|((device>>32)&~0xfff);minor=(device&0xff)|((device>>12)&~0xff)
            opens=[]
            for item in _matching(audits,event,transport,"openat",start,end):
                paths=[row for row in item["records"]if row["type"]=="PATH" and row["fields"].get("name")==str(c.FIXTURE)
                    and row["fields"].get("inode")==str(fixture["inode"]) and row["fields"].get("dev")==f"{major:02x}:{minor:02x}"]
                if item["exit"]==fixture["fd"] and len(paths)==1:opens.append(_positive_subset(item,paths))
            reads=[item for item in _matching(audits,event,transport,"read",start,end) if int(item["call"].get("a0","-1"),16)==fixture["fd"] and item["exit"]==fixture["bytes_read"]]
            need(len(opens)==len(reads)==1 and opens[0]["epoch"]<=reads[0]["epoch"],"pending_actual_native_v3_fixture_open_read")
            proofs+=opens+[_positive_subset(item)for item in reads]
    if operation=="remote_connection":
        channel=event["remote_socket"];closed(channel,{"client","server"})
        need(state["context"]["asset_id"]=="DMZ" and channel["client"][0]==c.ASSETS["DMZ"] and channel["server"]==[c.ASSETS["INTERNAL"],c.PORT]
             and event["connection_id"]==c.connection_id(channel["client"],channel["server"]) and event["target_asset_id"]=="INTERNAL","invalid_native_v3_delegated_socket")
        start,end=epoch(event["connect_started_epoch"]),epoch(event["connect_completed_epoch"])
        need(0<=end-start<=3.5 and abs(end-event["occurred_epoch"])<=.001,"invalid_native_v3_connect_interval")
        calls=[item for item in _matching(audits,event,transport,"connect",start,end) if sockaddr(item)==(c.ASSETS["INTERNAL"],c.PORT)]
        need(len(calls)==1,"pending_actual_native_v3_connect");proofs+=[_positive_subset(item,[record for record in item["records"]if record["type"]=="SOCKADDR"])for item in calls]
    if operation=="response_queued":
        need(event["transport_delivery_proven"]is False and 0<integer(event["application_bytes_queued"])<=c.MAX_RESPONSE,"queue_is_not_delivery")
    return proofs


def verify_native_series_v3(files,clock_pairs,enrollment,*,expected_input_inventory_sha256):
    """Only the full contiguous durable poll series mints an admissible batch.

    Every original complete audit line keeps its earliest acquired receipt.
    Only exact required positive subsets are used; no whole-group closure is
    claimed and ordinary auditd disk logs need not contain EOE records.
    Missing kernel/TLS/clock prerequisites stay pending. Later proof completion
    cannot change occurrence time or rewrite a previously admitted event.
    """
    need(type(enrollment)is NativeV3Enrollment,"protected_native_v3_enrollment_required")
    enrolled=enrollment.authorized_record();config=enrolled["profile"]["native_delegated_admission_v3"]
    need(isinstance(files,dict) and all(isinstance(k,str) and isinstance(v,bytes) for k,v in files.items())
         and all(len(v)<=capture.MAX_REPLY for v in files.values()) and sum(map(len,files.values()))<=128*1024*1024,"bounded_native_v3_acquisition_series_required")
    need(isinstance(clock_pairs,dict) and set(clock_pairs)<=set(config["sources"]),"separate_asset_clock_series_required")
    inventory={name:c.sha(raw) for name,raw in files.items()};clocks={}
    for asset,pairs in clock_pairs.items():
        need(isinstance(pairs,(list,tuple)) and 1<=len(pairs)<=32,"bounded_native_v3_clock_series_required")
        parsed=[];seen=set()
        for index,pair in enumerate(pairs):
            need(isinstance(pair,(tuple,list)) and len(pair)==2 and all(isinstance(raw,bytes) and 0<len(raw)<=65536 for raw in pair),"original_native_v3_clock_bytes_required")
            names=(f"clock-{asset}-{index:03}.json",f"clock-receipt-{asset}-{index:03}.json")
            need(not set(names)&set(inventory),"reserved_native_v3_clock_artifact_name")
            for name,raw in zip(names,pair):inventory[name]=c.sha(raw)
            need(c.sha(pair[0])not in seen,"repeated_native_v3_clock_capsule");seen.add(c.sha(pair[0]))
            parsed.append(clock_capsule(*pair,config,asset,config["sources"][asset]["boot_id"]))
        clocks[asset]=sorted(parsed,key=lambda item:(item["available"],item["sha256"]))
    digest(expected_input_inventory_sha256);need(c.sha(c.canonical(inventory))==expected_input_inventory_sha256,"protected_native_v3_input_inventory_pin_mismatch")
    need(files.get("profile.json")==c.canonical(enrolled["profile"])+b"\n" and "acquisition-series.json"in files,"complete_protected_native_v3_series_required")
    manifest=c.strict_json(files["acquisition-series.json"])
    closed(manifest,{"schema_version","kind","profile_sha256","entries"})
    need(type(manifest["schema_version"])is int and manifest["schema_version"]==3 and manifest["kind"]==capture.SERIES_KIND
         and manifest["profile_sha256"]==enrolled["profile_sha256"] and isinstance(manifest["entries"],list) and 1<=len(manifest["entries"])<=4096,"new_native_v3_complete_series_required")
    names={"profile.json","acquisition-series.json"};previous=None;states={};first_rows={};first_audit_records={};last_receipt=None
    prefix_hashes={};pending=[];artifact_received=[]
    for sequence,entry in enumerate(manifest["entries"],1):
        closed(entry,{"sequence","asset_id","previous_sha256","capture","receipt","capture_sha256","receipt_sha256"})
        asset=entry["asset_id"];need(asset in config["sources"],"native_v3_source_not_enrolled")
        expected_capture,expected_receipt,entry_name=("capture-%05d.json"%sequence,"receipt-%05d.json"%sequence,"entry-%05d.json"%sequence)
        need(type(entry["sequence"])is int and entry["sequence"]==sequence and entry["previous_sha256"]==(c.sha(c.canonical(previous)) if previous else None)
             and entry["capture"]==expected_capture and entry["receipt"]==expected_receipt,"missing_or_reordered_native_v3_acquisition")
        names.update((expected_capture,expected_receipt,entry_name))
        need({expected_capture,expected_receipt,entry_name}<=set(files) and files[entry_name]==c.canonical(entry)+b"\n"
             and c.sha(files[expected_capture])==entry["capture_sha256"] and c.sha(files[expected_receipt])==entry["receipt_sha256"],"original_native_v3_poll_bytes_required")
        state=_snapshot(files[expected_capture],files[expected_receipt],config,asset);value=state["snapshot"]
        receipt=c.strict_json(files[expected_receipt])
        # Independent asset queries may overlap. Their complete-byte arrival
        # order is monotone; each query's own wall/QPC bracket is checked above.
        need(last_receipt is None or state["received"]>=last_receipt,"native_v3_acquisition_reference_clock_regression")
        last_receipt=state["received"];artifact_received.append(last_receipt)
        row_hashes=[c.sha(c.canonical(detail["row"])) for detail in state["rows"]]
        if asset in states:
            prior=states[asset]
            need(value["listener_binding"]==prior["snapshot"]["listener_binding"] and value["custody"]==prior["snapshot"]["custody"]
                 and state["files"]["audit.log"].startswith(prior["files"]["audit.log"])
                 and row_hashes[:len(prefix_hashes[asset])]==prefix_hashes[asset],"native_v3_process_context_or_prefix_changed")
        prefix_hashes[asset]=row_hashes
        for detail in state["rows"]:
            key=(asset,detail["row"]["__CURSOR"])
            if key not in first_rows:first_rows[key]=detail
        for record in state["audit_records"]:
            key=(asset,record["absolute_start"])
            if key not in first_audit_records:first_audit_records[key]={"raw_receipt_epoch":state["received"],"sha256":record["raw_sha256"],
                "capture_sha256":c.sha(files[expected_capture]),"receipt_sha256":c.sha(files[expected_receipt]),"absolute_end":record["absolute_end"]}
            else:need(first_audit_records[key]["sha256"]==record["raw_sha256"] and first_audit_records[key]["absolute_end"]==record["absolute_end"],"native_v3a_original_kernel_line_changed")
        states[asset]=state;previous=entry
    need(set(files)==names,"native_v3_series_inventory_differs")
    need(sum(len(state["rows"]) for state in states.values())<=config["max_events"],"native_v3_source_inventory_capacity")
    # Validate actual TLS origin/context independently of producer assessment.
    auths={};opens={};by_session=defaultdict(list);details={};proofs={};selected_clocks={}
    for asset,state in states.items():
        for current in state["rows"]:
            detail=first_rows[(asset,current["row"]["__CURSOR"])];native=detail["native"]
            key=(asset,native["boot_id"],native["process_ref"],native["session_id"]);by_session[key].append(detail);details[(asset,detail["row"]["__CURSOR"])]=detail
            if native["operation"]=="authentication" and native["result"]=="success":
                need(key not in auths,"duplicate_native_v3_actual_authentication")
                need(native.get("tls_version")in{"TLSv1.2","TLSv1.3"} and any(item["ip"]==native["socket"]["client"][0]
                     and item["certificate_sha256"]==native["peer_certificate_sha256"] for item in state["transport"]["allowed_peers"]),"actual_native_v3_TLS_peer_mapping_required")
                auths[key]=detail
            if native["operation"]=="session_open" and native["result"]=="success":
                need(key not in opens and native["auth_session_id"]==native["session_id"]
                     and native["connection_id"]==c.connection_id(native["socket"]["client"],native["socket"]["server"]),"actual_native_v3_single_session_open_required")
                opens[key]=detail
    for key,items in by_session.items():
        asset=key[0];state=states[asset];auth=auths.get(key);peer=auth["native"]["peer_certificate_sha256"] if auth else None
        for detail in items:
            native=detail["native"];envelope=detail["envelope"]
            expected_auth={"method":"mutual_tls","peer_certificate_sha256":peer,"server_session_id":native["session_id"],"authentication_record_key":p.auth_key(native,peer) if peer else None}
            target,operation=asset,p.ACTION_MAP[native["operation"]]
            observation={"asset_id":target,"operation":operation,"server_epoch":native["occurred_epoch"]}
            assessment=p.authz_module().assess_context(state["registry"],peer_certificate_sha256=peer,**observation)
            need(envelope["authenticator"]==expected_auth and envelope["operation_observation"]==observation and envelope["producer_assessment"]==assessment.to_dict()
                 and envelope["registry_reference"]==p.registry_reference(state["registry"]),"native_v3_TLS_or_signed_context_claim_mismatch")
            if native["operation"]!="remote_connection":need(envelope["selected_outgoing_certificate_sha256"]is None,"unexpected_native_v3_outgoing_credential_claim")
            if native["result"]!="success":continue
            need(auth is not None and auth["native"]["socket"]==native["socket"] and 0<=native["occurred_epoch"]-auth["native"]["occurred_epoch"]<=c.SESSION_SECONDS+1,"native_v3_own_session_authentication_required")
            row_key=(asset,detail["row"]["__CURSOR"])
            scope_start=min(native["occurred_epoch"],int(detail["row"]["__REALTIME_TIMESTAMP"])/1e6,detail["capture_raw_start_epoch"])
            scope_end=max(native["occurred_epoch"],int(detail["row"]["__REALTIME_TIMESTAMP"])/1e6,detail["capture_raw_end_epoch"])
            clock=next((item for item in clocks.get(asset,[]) if item["start"]<=scope_start<=scope_end<=item["end"]),None)
            if clock is None:pending.append({"asset_id":asset,"cursor":detail["row"]["__CURSOR"],"reason":"independent_clock_not_available"});continue
            need(config["run_origin_epoch"]<=detail["capture_raw_start_epoch"]+clock["offset"]-clock["uncertainty"]
                 and detail["root_reference_before_epoch"]<=detail["capture_raw_read_start_epoch"]+clock["offset"]+clock["uncertainty"]
                 and detail["capture_raw_end_epoch"]+clock["offset"]-clock["uncertainty"]<=detail["raw_receipt_epoch"],"native_v3_raw_capture_reference_scope_invalid")
            selected_clocks[row_key]=clock
            try:proofs[row_key]=_kernel_proofs(detail,state)
            except AdmissionError as exc:
                if not str(exc).startswith("pending_"):raise
                pending.append({"asset_id":asset,"cursor":detail["row"]["__CURSOR"],"reason":str(exc)})
    def row_key(detail,asset):return asset,detail["row"]["__CURSOR"]
    def own_ready(key):
        asset=key[0]
        return auths.get(key) is not None and opens.get(key) is not None and row_key(auths[key],asset)in proofs and row_key(opens[key],asset)in proofs
    def parent_chain(child_key):
        if child_key[0]!="INTERNAL" or not own_ready(child_key):return None
        child_auth=auths[child_key];child_open=opens[child_key];child=child_open["native"];matches=[]
        for key,items in by_session.items():
            if key[0]!="DMZ" or not own_ready(key):continue
            for remote in items:
                native=remote["native"]
                if native["operation"]!="remote_connection" or row_key(remote,"DMZ")not in proofs:continue
                if native["auth_session_id"]!=child["session_id"] or native["connection_id"]!=child["connection_id"] or native["remote_socket"]!=child["socket"]:continue
                original_peer=auths[key]["native"]["peer_certificate_sha256"];child_peer=child_auth["native"]["peer_certificate_sha256"]
                mapping=[item for item in states["DMZ"]["context"]["outgoing_credentials"] if item["peer_certificate_sha256"]==original_peer]
                need(len(mapping)==1 and mapping[0]["certificate_sha256"]==child_peer
                     and remote["envelope"]["selected_outgoing_certificate_sha256"]==child_peer,"native_v3_actual_delegation_certificate_mismatch")
                matches.append((key,[auths[key],opens[key],remote,child_auth,child_open]))
        need(len(matches)<=1,"ambiguous_native_v3_actual_parent_chain")
        return matches[0] if matches else None
    chains={key:parent_chain(key) for key in by_session if key[0]=="INTERNAL"}
    events=[]
    for key,items in by_session.items():
        asset=key[0];state=states[asset]
        for detail in items:
            native=detail["native"];current_key=row_key(detail,asset);operation=native["operation"]
            if native["result"]!="success" or current_key not in proofs:continue
            if operation in{"authentication","response_queued"} and asset!="INTERNAL":continue
            if operation=="response_queued":continue  # Inventory only; queue never proves delivery.
            if operation!="authentication" and not own_ready(key):
                pending.append({"asset_id":asset,"cursor":detail["row"]["__CURSOR"],"reason":"own_actual_session_open_pending"});continue
            needed=[(asset,detail),(asset,auths[key])]
            if key in opens:needed.append((asset,opens[key]))
            origin_key=key;origin_status="direct_actual_server_session"
            if asset=="INTERNAL":
                origin_status="origin_unresolved_actual_child_transport"
            if operation=="remote_connection":
                child_keys=[child_key for child_key,value in chains.items() if value and value[0]==key and any(item is detail for item in value[1])]
                if len(child_keys)!=1:
                    pending.append({"asset_id":asset,"cursor":detail["row"]["__CURSOR"],"reason":"actual_child_session_chain_pending"});continue
                needed.extend(("INTERNAL",item) for item in (auths[child_keys[0]],opens[child_keys[0]]))
            refs=[];availability=[];valid=True
            for needed_asset,item in needed:
                item_key=row_key(item,needed_asset)
                if item_key not in proofs or item_key not in selected_clocks:valid=False;break
                clock=selected_clocks[item_key];availability.extend((item["raw_receipt_epoch"],clock["available"]))
                refs.append({"asset_id":needed_asset,"cursor":item["row"]["__CURSOR"],"journal_sha256":item["journal_sha256"],"capture_sha256":item["capture_sha256"],"raw_receipt_sha256":item["receipt_sha256"],"clock_sha256":clock["sha256"],"clock_receipt_sha256":clock["receipt_sha256"]})
                for audit in proofs[item_key]:
                    for record in audit["records"]:
                        first=first_audit_records[(needed_asset,record["absolute_start"])];availability.append(first["raw_receipt_epoch"])
                        refs.append({"asset_id":needed_asset,"audit_id":audit["id"],"record_type":record["type"],"raw_sha256":first["sha256"],
                            "absolute_byte_start":record["absolute_start"],"absolute_byte_end":record["absolute_end"],"raw_receipt_epoch":first["raw_receipt_epoch"],
                            "capture_sha256":first["capture_sha256"],"raw_receipt_sha256":first["receipt_sha256"]})
            if not valid:continue
            clock=selected_clocks[current_key];occurred=native["occurred_epoch"]+clock["offset"];complete=max(availability)
            need(config["run_origin_epoch"]<=occurred-clock["uncertainty"]<=occurred+clock["uncertainty"]<=complete,"native_v3_occurrence_interval_outside_proof")
            canonical_operation={"authentication":"remote_authentication","session_open":"remote_session_open" if asset=="INTERNAL" else "session_open","fixture_read":"collection_action"}.get(operation,operation)
            original_peer=auths[key]["native"]["peer_certificate_sha256"]
            action={"remote_authentication":"open_session","remote_session_open":"open_session","collection_action":"read_fixture"}.get(canonical_operation,p.ACTION_MAP[operation])
            assessment=p.authz_module().assess_context(state["registry"],peer_certificate_sha256=original_peer,asset_id=asset,operation=action,server_epoch=native["occurred_epoch"])
            transport_assessment=p.authz_module().assess_context(state["registry"],peer_certificate_sha256=auths[key]["native"]["peer_certificate_sha256"],
                asset_id=asset,operation=p.ACTION_MAP[operation],server_epoch=native["occurred_epoch"])
            event_id="native-v3-"+c.sha(c.canonical({"asset":asset,"boot":native["boot_id"],"producer":state["context"]["producer_id"],"cursor":detail["row"]["__CURSOR"]}))
            fact={"schema_version":3,"event_id":event_id,"sensor_id":asset.lower()+"-native-delegated-v3","asset_id":asset,"source":"auth" if canonical_operation in{"remote_authentication","remote_session_open"} else "endpoint",
                "operation":canonical_operation,"result":native["result"],"occurred_epoch":occurred,"session_id":native["session_id"],"process_ref":native["process_ref"],
                "boot_id":native["boot_id"],"execution_unit":c.UNIT,"native_record_id":detail["row"]["__CURSOR"],"source_context":assessment.source_context,"remote_delivery_proven":False}
            if canonical_operation in{"remote_connection","remote_authentication","remote_session_open"}:
                channel=native["remote_socket"] if operation=="remote_connection" else native["socket"]
                fact.update(source_asset_id="DMZ",target_asset_id="INTERNAL",connection_id=c.connection_id(channel["client"],channel["server"]),auth_session_id=native.get("auth_session_id",native["session_id"]))
            if canonical_operation=="collection_action":fact["claim_kind"]="collection_only_no_remote_completion"
            origin={"status":origin_status,"physical_client_agent_proved":False,"origin_asset_id":origin_key[0] if asset=="DMZ" else None,"origin_boot_id":origin_key[1] if asset=="DMZ" else None,
                "origin_process_ref":origin_key[2] if asset=="DMZ" else None,"origin_server_session_id":origin_key[3] if asset=="DMZ" else None,
                "actual_transport_server_session_id":native["session_id"],"actual_transport_peer_certificate_sha256":auths[key]["native"]["peer_certificate_sha256"],"origin_peer_certificate_sha256":original_peer if asset=="DMZ" else None}
            events.append({"record_type":"activity","fact":fact,"transport_assessment":transport_assessment.to_dict(),"entity":{"asset_id":asset,"boot_id":native["boot_id"],"producer_id":state["context"]["producer_id"],"process_ref":native["process_ref"],"server_session_id":native["session_id"]},
                "event_id":event_id,"occurred_epoch":occurred,"source_epoch":{"asset_id":asset,"boot_id":native["boot_id"],"producer_id":state["context"]["producer_id"]},"origin_attribution":origin,
                "occurred_interval_lower_epoch":occurred-clock["uncertainty"],"occurred_interval_upper_epoch":occurred+clock["uncertainty"],"raw_receipt_epoch":detail["raw_receipt_epoch"],"proof_complete_epoch":complete,
                "proof":{"kernel_proof_contract":KERNEL_PROOF_CONTRACT,"whole_audit_event_completeness_claimed":False,"prerequisites":refs,"actual_transport_socket":native["socket"],"actual_worker_sequence":detail["envelope"]["worker_sequence"],"authorization":assessment.to_dict(),"computed_application_result_is_not_delivery":True}})
    # Optional origin proof is a NEW context record. It neither changes a
    # child's transport entity nor raises its local activity proof time.
    for child_key,chain in chains.items():
        if chain is None:continue
        parent_key,chain_rows=chain;refs=[];availability=[];raw_receipts=[];valid=True
        for item in chain_rows:
            item_asset="DMZ" if item["native"]["socket"]["server"][0]==c.ASSETS["DMZ"] else "INTERNAL"
            item_key=row_key(item,item_asset)
            if item_key not in proofs or item_key not in selected_clocks:valid=False;break
            clock=selected_clocks[item_key];availability.extend((item["raw_receipt_epoch"],clock["available"]));raw_receipts.append(item["raw_receipt_epoch"])
            refs.append({"asset_id":item_asset,"cursor":item["row"]["__CURSOR"],"journal_sha256":item["journal_sha256"],"capture_sha256":item["capture_sha256"],"raw_receipt_sha256":item["receipt_sha256"],"clock_sha256":clock["sha256"],"clock_receipt_sha256":clock["receipt_sha256"]})
            for audit in proofs[item_key]:
                for record in audit["records"]:
                    first=first_audit_records[(item_asset,record["absolute_start"])];availability.append(first["raw_receipt_epoch"]);raw_receipts.append(first["raw_receipt_epoch"])
                    refs.append({"asset_id":item_asset,"audit_id":audit["id"],"record_type":record["type"],"raw_sha256":first["sha256"],
                        "absolute_byte_start":record["absolute_start"],"absolute_byte_end":record["absolute_end"],"raw_receipt_epoch":first["raw_receipt_epoch"],
                        "capture_sha256":first["capture_sha256"],"raw_receipt_sha256":first["receipt_sha256"]})
        if not valid:continue
        child=opens[child_key]["native"];clock=selected_clocks[row_key(opens[child_key],"INTERNAL")]
        occurred=child["occurred_epoch"]+clock["offset"];complete=max(availability)
        child_epoch={"asset_id":"INTERNAL","boot_id":child["boot_id"],"producer_id":states["INTERNAL"]["context"]["producer_id"]}
        entity={**child_epoch,"process_ref":child["process_ref"],"server_session_id":child["session_id"]}
        parent_peer=auths[parent_key]["native"]["peer_certificate_sha256"]
        origin={"status":"verified_parent_child_TLS_chain","physical_client_agent_proved":False,"origin_asset_id":"DMZ","origin_boot_id":parent_key[1],"origin_process_ref":parent_key[2],"origin_server_session_id":parent_key[3],
            "origin_peer_certificate_sha256":parent_peer,"actual_transport_server_session_id":child["session_id"],"actual_transport_peer_certificate_sha256":auths[child_key]["native"]["peer_certificate_sha256"]}
        update_id="native-v3-lineage-"+c.sha(c.canonical({"child":entity,"parent":list(parent_key),"connection_id":child["connection_id"]}))
        events.append({"record_type":"lineage_update","fact":None,"event_id":update_id,"entity":entity,"occurred_epoch":occurred,"source_epoch":child_epoch,"origin_attribution":origin,
            "occurred_interval_lower_epoch":occurred-clock["uncertainty"],"occurred_interval_upper_epoch":occurred+clock["uncertainty"],"raw_receipt_epoch":max(raw_receipts),"proof_complete_epoch":complete,
            "proof":{"kernel_proof_contract":KERNEL_PROOF_CONTRACT,"whole_audit_event_completeness_claimed":False,"prerequisites":refs,"context_only":True,"effective_only_from_admission":True,"actual_child_connection_id":child["connection_id"],"source_context_rewrite_prohibited":True}})
    result={"schema_version":3,"kind":"verified_native_v3a_positive_record_series","kernel_proof_contract":KERNEL_PROOF_CONTRACT,"profile_sha256":enrolled["profile_sha256"],"input_inventory_sha256":expected_input_inventory_sha256,
        "series_sha256":c.sha(files["acquisition-series.json"]),"prefix_record_hashes":prefix_hashes,"events":events,"pending":pending,
        "complete_epoch":max([*artifact_received,*[event["proof_complete_epoch"] for event in events]]),"all_record_count":sum(len(s["rows"]) for s in states.values()),
        "source_epochs":{asset:{"asset_id":asset,"boot_id":s["context"]["source_boot_id"],"producer_id":s["context"]["producer_id"]} for asset,s in states.items()},
        "listener_bindings":{asset:s["snapshot"]["listener_binding"] for asset,s in states.items()}}
    need(len(c.canonical(result))<=config["max_bytes"],"native_v3_verified_inventory_capacity")
    return VerifiedNativeV3Series(result,_token=_TOKEN)


class NativeV3AsOfAdmission:
    """Offline replay only; actual source epochs cannot be reset by fresh UUIDs."""
    def __init__(self,enrollment,*,mode="offline_replay"):
        need(type(enrollment)is NativeV3Enrollment,"protected_native_v3_enrollment_required")
        need(mode=="offline_replay","native_v3_live_requires_independent_durable_checkpoint_activation")
        self._enrolled=enrollment.authorized_record();self._config=self._enrolled["profile"]["native_delegated_admission_v3"]
        self.admission_stream_id="native-delegated-admission-v3-"+c.sha(c.canonical({"profile":self._enrolled["profile_sha256"],"provider":_MODULE_SHA,"observer":self._config["observer_epoch_id"]}))
        self._prefix={};self._epochs={};self._bindings={};self._seen={};self._sequence=0;self._watermark=self._config["run_origin_epoch"];self._halted=False;self._bytes=0
    def _fatal(self,reason):self._halted=True;raise AdmissionError(reason)
    def ingest(self,batch,*,admitted_at_epoch):
        need(not self._halted,"native_v3_stream_halted");need(type(batch)is VerifiedNativeV3Series,"complete_protected_native_v3_series_required")
        value=batch.authorized_record();now=epoch(admitted_at_epoch)
        if now<self._watermark:self._fatal("native_v3_coordinator_clock_regression")
        need(value["profile_sha256"]==self._enrolled["profile_sha256"] and now>=value["complete_epoch"],"native_v3_proof_not_available_at_callback")
        for asset,prefix in self._prefix.items():
            new=value["prefix_record_hashes"].get(asset,[])
            if new[:len(prefix)]!=prefix or value["source_epochs"].get(asset)!=self._epochs[asset] or value["listener_bindings"].get(asset)!=self._bindings[asset]:self._fatal("native_v3_source_epoch_or_prefix_changed")
        for event in value["events"]:
            prior=self._seen.get(event["event_id"])
            if prior is not None:
                original=prior.authorized_record()
                if event["raw_receipt_epoch"]<original["raw_receipt_epoch"]:self._fatal("native_v3_prior_raw_acquisition_omitted")
                if event["proof_complete_epoch"]<original["proof_complete_epoch"]:self._fatal("native_v3_prior_proof_acquisition_omitted")
                if (event["occurred_epoch"]!=original["occurred_epoch"] or event["fact"]!=original["payload"]["native_fact"]):
                    self._fatal("native_v3_prior_occurrence_or_own_activity_changed")
        unseen=[event for event in value["events"] if event["event_id"]not in self._seen]
        size=sum(len(c.canonical(event)) for event in unseen)
        if value["all_record_count"]>self._config["max_events"] or self._bytes+size>self._config["max_bytes"]:self._fatal("native_v3_admission_capacity")
        output=[]
        for event in sorted(unseen,key=lambda item:(item["proof_complete_epoch"],item["occurred_epoch"],item["event_id"])):
            fact=event["fact"];origin=event["origin_attribution"];self._sequence+=1
            selector=event["entity"]
            record={"schema_version":3,"kind":KIND,"kernel_proof_contract":KERNEL_PROOF_CONTRACT,"record_type":event["record_type"],"admission_mode":"offline_replay","admission_stream_id":self.admission_stream_id,"admission_sequence":self._sequence,
                "run_id":self._config["run_id"],"reference_clock_id":self._config["reference_clock_id"],"run_origin_epoch":self._config["run_origin_epoch"],
                "event_id":event["event_id"],"public_entity_id":"native-entity-v3-"+c.sha(c.canonical(selector)),"server_session_id":selector["server_session_id"],"target_scope_id":selector["asset_id"],"source_epoch":event["source_epoch"],
                "occurred_epoch":event["occurred_epoch"],"occurred_interval_lower_epoch":event["occurred_interval_lower_epoch"],"occurred_interval_upper_epoch":event["occurred_interval_upper_epoch"],
                "raw_receipt_epoch":event["raw_receipt_epoch"],"proof_complete_epoch":event["proof_complete_epoch"],"admitted_at_epoch":now,"age_at_admission_s":now-event["occurred_epoch"],
                "origin_attribution":origin,"provider_module_sha256":_MODULE_SHA,"payload":{"native_fact":fact,"native_source_proof":event["proof"],"transport_assessment":event.get("transport_assessment"),
                    "context_only":event["record_type"]=="lineage_update","input_inventory_sha256":value["input_inventory_sha256"],"series_sha256":value["series_sha256"]}}
            protected=AdmittedNativeDelegatedEventV3(record,_token=_TOKEN);self._seen[event["event_id"]]=protected;output.append(protected)
        self._prefix=value["prefix_record_hashes"];self._epochs=value["source_epochs"];self._bindings=value["listener_bindings"];self._watermark=now;self._bytes+=size
        return tuple(output)
