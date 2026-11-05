"""Explicit admission of a terminally interrupted, immutable API prefix.

This separate kind NEVER changes the original failure manifest or creates a
successful legacy child. All original chunks/first receipts remain payloads.
Only independently clocked and authenticated positive facts enter features;
unclocked/source-proof-unavailable rows remain explicit unavailable inventory.
This is a development partial series, never a complete normal-control result.
"""
from __future__ import annotations
import base64, hashlib, json, math
from pathlib import Path
import incremental_http_r08b as original
from incremental_http_r08b import (API_SOURCES, API_UNIT_SHA, RAW_KIND, MAX_CAPTURE, MAX_FRAME, MAX_FRAMES, PROTOCOL_SHA256,
    _api, _clock_series, _receipt, _reply, _write, request, validate_enrollment)
from continuous_native_evidence import closed, finite, require, v2
KIND='measured_partial_incremental_http_authorization_r08b'
INDEX_KIND='independently_pinned_partial_incremental_http_inputs_r08b'
ORIGINAL_SOURCE_SHA='948f83bdf90a745d73bdc7371c9d06fe5aa23f2f079d9e3b99eef4ba77c9c6ab'
IMPLEMENTATION_REVISION='partial-http-size-bounded-memory-replay-v4'
INDEXED_WINDOWS_SHA256='9f0fd229d407db092613b25904d52b697eb6e0eeb78c45f4f146d1e409c580d8'
AMENDMENT_SHA='2142fa5f68e14a3ff788f7fd31c00aca462b0e51063ad36349b8de51e63423c8'
TERMINAL_NAMES={'final':'terminal-final.json','diagnosis':'terminal-io-diagnosis.json','amendment':'source-amendment.json'}
COVERAGE={'positive_observed_prefix':True,'whole_behavior':'unobserved','healthy_idle_proved':False,
          'state_path_admitted':False,'stream_discontinuity':False,'within_prefix_receipt_chain_contiguous':True,
          'continuity_after_last_receipt':'unobserved','terminal_acquisition_failure_preserved':True}

def _original_pin():
    require(v2.sha(Path(original.__file__).read_bytes())==ORIGINAL_SOURCE_SHA,'reviewed original incremental source parser changed')
    require(v2.sha(Path(__file__).with_name('indexed_windows_r08b.py').read_bytes())==INDEXED_WINDOWS_SHA256,'reviewed exact indexed window adapter changed')

def _termination(payloads,manifest,metadata=None):
    _original_pin()
    header=v2.strict_json(payloads['source/manifest.json'])
    final=v2.strict_json(payloads['terminal-final.json']);diagnosis=v2.strict_json(payloads['terminal-io-diagnosis.json'])
    amendment=v2.strict_json(payloads['source-amendment.json'])
    pins=manifest['terminal_controls']
    require(set(pins)==set(TERMINAL_NAMES)and all(v2.sha(payloads[name])==pins[key]for key,name in TERMINAL_NAMES.items()),'independently pinned terminal control bytes differ')
    require(pins['amendment']==AMENDMENT_SHA and amendment['readonly_reader_source_sha256']==v2.sha(original.reader_source())
        and amendment['app_source_sha256']==API_SOURCES and amendment['source_kind']==original.KIND,'original source amendment differs')
    require(final['status']=='mechanical_failure_preserved'and final['error_type']=='OSError'
        and final['kind']=='actual_normal_control_source_acquisition_not_model_evaluation'and final['model_or_GT_used']is False
        and final['readiness_completed']is True and final['blocks_completed']==8,'only preserved partial eight-block development control is admitted')
    require(header['failure']=='operator_mechanical_OSError'and header['status']=='refused_suffix_preserved'
        and final['raw_capture']['failure']==header['failure']and final['raw_capture']['sha256']==manifest['source_manifest_sha256']
        and final['raw_capture']['payload_artifacts']==manifest['source_inventory']==header['files_sha256']
        and final['source_frames']+1==header['recorded_replies'],'terminal failure/source inventory association differs')
    require(diagnosis['kind']=='read_only_normal_control_terminal_io_diagnosis_r08b'
        and diagnosis['original_final_sha256']==pins['final']and diagnosis['original_manifest_sha256']==manifest['source_manifest_sha256']
        and diagnosis['original_failure']==header['failure']and diagnosis['actual_durable_frames']==header['recorded_replies']
        and diagnosis['F_last_chunk_exists']is False and diagnosis['raw_bytes_or_receipts_modified']is False
        and diagnosis['model_or_truth_read']is False,'independent terminal I/O diagnosis differs')
    receipts=[v2.strict_json(line)for line in payloads['source/receipts.jsonl'].splitlines()]
    last=receipts[-1]['event']
    require(diagnosis['last_complete_original_receipt']==last['receipt']
        and diagnosis['last_C_chunk_sha256']==last['frame_sha256'],'terminal diagnosis changed actual last raw receipt')
    require(final['reference_clock_id']==manifest['reference_clock_id']
        and final['run_start_epoch']==manifest['run_start_epoch'],'terminal/source reference clock binding differs')
    if metadata is not None:require(final['actual_api_producer']==metadata,'terminal actual producer differs')
    return header['failure']

def admit_payloads(source_payloads,pin,expected_inventory=None):
    """Replay immutable captured bytes after real-file custody/pin admission.

    No temporary capture is manufactured. Header, exact inventory, all byte
    hashes/caps, original receipts and the original reply parser remain checked.
    The input container is detached; every retained value must be immutable bytes.
    """
    _original_pin()
    require(isinstance(source_payloads,dict)and all(isinstance(name,str)and type(raw)is bytes for name,raw in source_payloads.items()),"immutable original source payload bytes required")
    payloads=dict(source_payloads)
    require("manifest.json"in payloads,"original failed source manifest missing")
    raw=payloads["manifest.json"]
    require(0<len(raw)<=8*1024*1024 and v2.sha(raw)==pin,"independently pinned original source manifest differs")
    header=v2.strict_json(raw)
    closed(header,{"schema_version","kind","protocol_sha256","files_sha256","recorded_replies","failure","status",
                   "continuous_behaviour_coverage_claimed","source_attestation_claimed","first_receipts_durable_before_parse"})
    require(header["schema_version"]==1 and header["kind"]==RAW_KIND and header["protocol_sha256"]==PROTOCOL_SHA256
        and header["continuous_behaviour_coverage_claimed"]is False and header["source_attestation_claimed"]is False
        and header["first_receipts_durable_before_parse"]is True,"incremental root/SSH source trust scope mismatch")
    inventory=header["files_sha256"]
    if expected_inventory is not None:require(inventory==expected_inventory,"reserved raw API chunk inventory differs")
    require(type(header["recorded_replies"])is int and 0<header["recorded_replies"]<=MAX_FRAMES,"bounded nonempty API chunk source required")
    require(set(inventory)=={"source-enrollment.json","receipts.jsonl",*(f"chunk-{n:05d}.json"for n in range(header["recorded_replies"]))}
        and set(payloads)==set(inventory)|{"manifest.json"},"exact immutable original chunk inventory required")
    for name,digest in inventory.items():
        limit=MAX_CAPTURE if name=="receipts.jsonl"else MAX_FRAME
        require(len(payloads[name])<=limit and v2.sha(payloads[name])==digest,"original source payload hash/size differs")
    require(sum(len(payloads[name])for name in inventory)<=MAX_CAPTURE,"actual immutable API capture capacity exceeded")
    enrolled=validate_enrollment(v2.strict_json(payloads["source-enrollment.json"]))
    previous=previous_receipt=previous_hash=None;rows=[];frames=[];metadata=None
    events=[v2.strict_json(line)for line in payloads["receipts.jsonl"].splitlines()]
    require(len(events)==header["recorded_replies"]and payloads["receipts.jsonl"].endswith(b"\n"),"durable complete receipt inventory mismatch")
    for sequence,item in enumerate(events):
        closed(item,{"event","sha256"});event=item["event"]
        closed(event,{"event_seq","previous_sha256","frame","frame_sha256","request","receipt"})
        require(event["event_seq"]==sequence and event["previous_sha256"]==previous_hash and item["sha256"]==v2.sha(v2.canonical(event))
            and event["frame"]==f"chunk-{sequence:05d}.json"and event["frame_sha256"]==v2.sha(payloads[event["frame"]]),"durable API source/receipt chain differs")
        query=event["request"]
        require(query==request(query["case_id"],query["producer_id"],previous["offset_after"]if previous else 0,previous["binding"]if previous else None),"source offset/identity receipt sequence differs")
        received=_receipt(event["receipt"],enrolled["reference_clock_id"],previous_receipt)
        reply,data=_reply(payloads[event["frame"]],query,previous);metadata=reply["metadata"]
        for line in data.splitlines():rows.append((v2.strict_json(line),received,event["frame_sha256"]))
        frames.append(reply);previous=reply;previous_receipt=event["receipt"];previous_hash=item["sha256"]
    require(header["failure"]=="operator_mechanical_OSError"and header["status"]=="refused_suffix_preserved","explicit preserved terminal acquisition failure required")
    require(bool(rows),"no measured HTTP observations; empty prefix cannot establish q0")
    return rows,metadata,enrolled,frames,payloads


def admit_stream(root,pin,expected_inventory=None):
    """Strict real-file entry point; custody is checked before byte replay."""
    import continuous_native_r08b as shared
    root=shared.protected._canonical(root,directory=True)
    raw=shared.read_file(root/"manifest.json",pin,8*1024*1024);header=v2.strict_json(raw)
    inventory=header.get("files_sha256");number=header.get("recorded_replies")
    require(isinstance(inventory,dict)and type(number)is int and 0<number<=MAX_FRAMES,"bounded original source inventory required")
    require(set(inventory)=={"source-enrollment.json","receipts.jsonl",*(f"chunk-{n:05d}.json"for n in range(number))}
        and {path.name for path in root.iterdir()}==set(inventory)|{"manifest.json"},"exact durable API chunk inventory required")
    payloads={"manifest.json":raw}
    for name,digest in inventory.items():
        payloads[name]=shared.read_file(root/name,digest,MAX_CAPTURE if name=="receipts.jsonl"else MAX_FRAME)
    return admit_payloads(payloads,pin,expected_inventory)


def reconstruct(payloads,manifest):
    import continuous_native_r08b as shared
    from authorization_evidence import verified_context_admission
    from continuous_http_r08b import PUBLIC_NAMES,_public
    from indexed_windows_r08b import build_windows
    from public_entity_r08b import binding
    profile=v2.strict_json(payloads["profile.json"]);shared.protected._no_truth(profile);reference=shared.clock_id(profile)
    origin,width=finite(manifest["run_start_epoch"]),finite(manifest["window_seconds"])
    _termination(payloads,manifest)
    require(width>0,"positive declared observed window duration required")
    source_files={name.split("/",1)[1]:raw for name,raw in payloads.items()if name.startswith("source/")}
    observed,metadata,enrolled,frames,_=admit_payloads(source_files,manifest["source_manifest_sha256"],manifest["source_inventory"])
    require(enrolled["reference_clock_id"]==reference==manifest["reference_clock_id"],"actual source and admitted operator clocks differ")
    _termination(payloads,manifest,metadata)
    public={name:payloads["public-"+name]for name in PUBLIC_NAMES|{"publication.json"}}
    registry,context_available=_public(public,payloads["publication-receipt.json"],profile,reference,metadata["boot_id"])
    require(metadata["registry_sha256"]==registry.registry_sha256 and all(frame["registry_file_sha256"]==v2.sha(public["registry.json"])
        and frame["public_key_sha256"]==v2.sha(public["issuer.pub"])for frame in frames),"actual stream publication differs from independent protected context")
    contract=_api();admitted=contract.admit_rows([row for row,_,_ in observed],metadata,registry,expected_sources=API_SOURCES)
    clocks=_clock_series(payloads,manifest["clocks"],reference,metadata["boot_id"])
    events,bindings,assessments,provenance,entities=[],[],{},{},{}
    authentication_available={};unavailable=[]
    for (raw_row,raw_received,frame_sha),(row,computed)in zip(observed,admitted):
        require(row==raw_row,"actual protected source row association changed")
        access,session=row["access"],row["session_after"];raw_epoch=finite(access["time"])
        selected=next((clock for clock in clocks if clock["measured"]["valid_raw_start_epoch"]<=raw_epoch
            <=raw_epoch+access["request_time"]<=clock["measured"]["valid_raw_end_epoch"]),None)
        if selected is None:
            unavailable.append({'raw_source_row_sha256':v2.sha(v2.canonical(row)),'raw_chunk_sha256':frame_sha,
                'raw_first_receipt_epoch':raw_received,'original_raw_source_epoch':raw_epoch,'canonical_event_count_if_proof_available':len(computed),
                'reason':'independent_source_clock_scope_unavailable','feature_admitted':False})
            continue
        measured=selected["measured"];occurred=raw_epoch+measured["offset_s"]
        base_available=max(raw_received,context_available,selected["available_epoch"])
        reference_id=contract.evidence_ref(metadata["producer_id"],access["request_id"])
        own_auth=row["authentication"]
        if own_auth is not None and own_auth["result"]=="success":authentication_available[reference_id]=base_available
        auth_ref=session["authentication_ref"]if session else None
        if auth_ref is not None:
            if auth_ref not in authentication_available:
                unavailable.append({'raw_source_row_sha256':v2.sha(v2.canonical(row)),'raw_chunk_sha256':frame_sha,
                    'raw_first_receipt_epoch':raw_received,'original_raw_source_epoch':raw_epoch,'canonical_event_count_if_proof_available':len(computed),
                    'reason':'already_received_clocked_login_proof_unavailable','feature_admitted':False})
                continue
        available=max(base_available,authentication_available.get(auth_ref,base_available))
        require(origin<=occurred and occurred+measured["uncertainty_s"]<=available,"actual event/clock/proof receipt order impossible")
        for kind,assessment in computed.items():
            identifier="api-v2-"+contract.digest((kind+"|"+reference_id).encode())[:32]
            event={"event_id":identifier,"source":"http"if kind=="http"else"auth","sensor_id":access["sensor_id"],
                "request_id":access["request_id"],"session_id":session["session_id"]if session else access["request_id"],
                "occurred_epoch":occurred,"occurred_s":occurred-origin,"received_s":available-origin,"run_start_epoch":origin,
                "operation":"http_request"if kind=="http"else"auth_attempt","target":contract.ASSET,"asset_id":contract.ASSET,
                "subject_id":access["remote_addr"],"peer_ip":access["remote_addr"],"source_context":{}}
            if kind=="http":
                event.update(route=access["uri"],method=access["request_method"],status=access["status"],
                    result="success"if access["status"]<400 else"denied",bytes=access["body_bytes_sent"],latency_ms=access["request_time"]*1000)
                if"http_x_forwarded_for"in access:event["forwarded_for"]=access["http_x_forwarded_for"]
            else:event.update(route="/api/login",method="POST",result=own_auth["result"],object_id=own_auth["attempted_account"])
            events.append(event);assessments[identifier]=assessment
            principal=session["principal"]if session else None
            entities[identifier]=binding(namespace="http_ldap_session_r08b",principal=principal,certificate=None,
                issuer=access["sensor_id"]if session else None,session=session["session_id"]if session else None,
                scope=contract.ASSET,resolved=session is not None,evidence_refs=[reference_id,auth_ref])
            if session is not None:
                item={"verified":True,"authority":"application","namespace":contract.NAMESPACE,"issuer_sensor_id":access["sensor_id"],
                    "server_session_id":session["session_id"],"selector":{"event_id":identifier,"sensor_id":access["sensor_id"]},
                    "valid_from_epoch":occurred,"valid_until_epoch":math.nextafter(occurred+access["request_time"],math.inf)}
                if principal is not None and assessment.available:
                    item.update(entity_kind="authenticated_session",principal_id=assessment.to_dict()["principal_id"],
                        source_context=assessment.source_context,authentication_proof={"method":"ldap_session","sensor_id":access["sensor_id"],"evidence_ref":auth_ref})
                else:item.update(entity_kind="server_session",source_context={"identity_verified":False,"principal_type":"unknown"})
                bindings.append(item)
            provenance[identifier]={"raw_first_receipt_epoch":raw_received,"proof_complete_first_receipt_epoch":available,
                "reference_clock_id":reference,"clock_uncertainty_s":measured["uncertainty_s"],"source_clock_sha256":selected["clock_sha256"],
                "clock_receipt_sha256":selected["clock_receipt_sha256"],"clock_first_complete_epoch":selected["available_epoch"],
                "public_context_first_complete_epoch":context_available,"original_raw_source_epoch":raw_epoch,
                "original_mapped_occurred_epoch":occurred,"raw_source_row_sha256":v2.sha(v2.canonical(row)),"source_raw_manifest_sha256":manifest["source_manifest_sha256"],
                "raw_chunk_sha256":frame_sha,"actual_authentication_ref":auth_ref,"authentication_proof_available_epoch":authentication_available.get(auth_ref),
                "actual_source_pid":metadata["pid"],"actual_source_boot_id":metadata["boot_id"],"assessment":assessment.to_dict(),
                "first_raw_receipt_retimed":False,"future_context_backfill_used":False}
    require(bool(events),"partial source has no independently proof-complete positive events")
    windows=build_windows(events,window_seconds=width,identity_enrichment={"bindings":bindings},trusted_proxies=(contract.PROXY+"/32",))
    for row in windows:row["run_start_epoch"]=origin
    proof={"schema_version":1,"kind":KIND,"events":provenance,"public_entity_bindings":entities,"reference_clock_id":reference,
        "raw_first_receipts_preserved":True,"live_computation_at_receipt_claimed":False,
        "source_trust":"pinned_root_operator_ssh_and_existing_nonattacked_api_tcb_not_kernel_or_remote_attestation",
        "partial_acquisition":{"original_failure":_termination(payloads,manifest),"unavailable_source_rows":unavailable,
            "full_nine_block_completion_claimed":False,"coverage_quality":COVERAGE}}
    authorization=verified_context_admission(windows,profile,assessments,proof)
    derived={"windows.jsonl":b"".join(shared.encoded(row)for row in windows),"http-provenance.json":shared.encoded(proof),"unavailable-source-rows.jsonl":b"".join(shared.encoded(row)for row in unavailable)}
    return windows,profile,None,authorization,derived

def prepare(index_path,pin,output):
    import continuous_native_r08b as shared
    from continuous_http_r08b import PUBLIC_NAMES
    shared.protected._check_output(output);index=v2.strict_json(shared.read_file(index_path,pin,8*1024*1024))
    closed(index,{"schema_version","kind","protocol_sha256","run_start_epoch","window_seconds","profile","stream","publication","publication_receipt","clocks","terminal_controls","reference_clock_id"})
    require(index["schema_version"]==1 and index["kind"]==INDEX_KIND and index["protocol_sha256"]==shared.PROTOCOL_SHA256,
            "independently pinned incremental HTTP r08b inputs required")
    payloads={}
    controls=index['terminal_controls'];closed(controls,set(TERMINAL_NAMES));control_pins={}
    for key,name in TERMINAL_NAMES.items():
        item=shared.descriptor(controls[key]);payloads[name]=shared.read_file(item['path'],item['sha256'],8*1024*1024);control_pins[key]=item['sha256']
    profile=shared.descriptor(index["profile"]);payloads["profile.json"]=shared.read_file(profile["path"],profile["sha256"],1024*1024)
    stream=index["stream"];closed(stream,{"manifest","payload_artifacts"});source=shared.descriptor(stream["manifest"])
    source_raw=shared.read_file(source["path"],source["sha256"],8*1024*1024);header=v2.strict_json(source_raw)
    require(header.get("kind")==RAW_KIND and header["files_sha256"]==stream["payload_artifacts"],"reserved incremental HTTP source inventory differs")
    payloads["source/manifest.json"]=source_raw
    for name,digest in header["files_sha256"].items():
        shared.filename(name);payloads["source/"+name]=shared.read_file(Path(source["path"]).parent/name,digest,MAX_CAPTURE if name=="receipts.jsonl"else MAX_FRAME)
    public=shared.descriptor(index["publication"]);raw=shared.read_file(public["path"],public["sha256"],65536);publication=v2.strict_json(raw)
    require(set(publication["files_sha256"])==PUBLIC_NAMES,"exact protected API publication required")
    payloads["public-publication.json"]=raw
    for name,digest in publication["files_sha256"].items():payloads["public-"+name]=shared.read_file(Path(public["path"]).parent/name,digest,131072)
    receipt=shared.descriptor(index["publication_receipt"]);payloads["publication-receipt.json"]=shared.read_file(receipt["path"],receipt["sha256"],131072)
    require(isinstance(index["clocks"],list)and 1<=len(index["clocks"])<=4096,"bounded measured clock series required")
    clocks=[]
    for ordinal,pair in enumerate(index["clocks"]):
        closed(pair,{"clock","receipt"});item={}
        for key in pair:
            descriptor=shared.descriptor(pair[key]);name=f"clock-{ordinal:04d}-{key}.json"
            payloads[name]=shared.read_file(descriptor["path"],descriptor["sha256"],1024*1024);item[key]=name
        clocks.append(item)
    require(sum(map(len,payloads.values()))<=MAX_CAPTURE,"incremental HTTP complete source capacity exceeded")
    captures=[{"manifest_sha256":source["sha256"]}]
    manifest={"schema_version":2,"kind":KIND,"protocol_sha256":shared.PROTOCOL_SHA256,"input_index_sha256":pin,
        "run_start_epoch":index["run_start_epoch"],"window_seconds":index["window_seconds"],"source_manifest_sha256":source["sha256"],
        "source_inventory":stream["payload_artifacts"],"clocks":clocks,"captures":captures,
        "first_receipt_preserved":True,"proof_complete_availability_preserved":True,"future_identity_enrichment_used":False,
        "ground_truth_used":False,"model_fitted":False,"live_inference_claimed":False,
        "coverage_quality":COVERAGE,"terminal_controls":control_pins,"reference_clock_id":index["reference_clock_id"]}
    rows,_,_,_,derived=reconstruct(payloads,manifest);payloads.update(derived)
    manifest.update(event_count=sum(len(row["events"])for row in rows),window_count=len(rows),files_sha256={name:v2.sha(raw)for name,raw in payloads.items()})
    # The complete source/typed proof was reconstructed above from pinned
    # real-file bytes. Do not manufacture and reread a temporary capture.
    # load_prepared independently replays the actual written artifact later.
    require(all(type(raw)is bytes and v2.sha(raw)==manifest["files_sha256"][name]for name,raw in payloads.items()),"prepared immutable payload inventory changed")
    raw_manifest=shared.encoded(manifest)
    destination=shared.protected._new_output(output)
    for name,raw in{**payloads,"manifest.json":raw_manifest}.items():
        path=destination/name;path.parent.mkdir(parents=True,exist_ok=True);_write(path,raw)
    return{"status":KIND,"manifest_sha256":v2.sha(raw_manifest),"windows_sha256":manifest["files_sha256"]["windows.jsonl"],
        "payload_artifacts":manifest["files_sha256"],"events":manifest["event_count"],"windows":len(rows)}

def load_prepared(root,pin,*,expected_inventory=None,expected_windows_sha256=None):
    import continuous_native_r08b as shared
    from continuous_http_r08b import PUBLIC_NAMES
    root=shared.protected._canonical(root,directory=True);manifest=v2.strict_json(shared.read_file(root/"manifest.json",pin,8*1024*1024))
    closed(manifest,{"schema_version","kind","protocol_sha256","input_index_sha256","run_start_epoch","window_seconds",
        "source_manifest_sha256","source_inventory","clocks","captures","first_receipt_preserved","proof_complete_availability_preserved",
        "future_identity_enrichment_used","ground_truth_used","model_fitted","live_inference_claimed","coverage_quality",
        "event_count","window_count","files_sha256","terminal_controls","reference_clock_id"})
    require(manifest["schema_version"]==2 and manifest["kind"]==KIND and manifest["protocol_sha256"]==shared.PROTOCOL_SHA256
        and shared.protected._digest(manifest["input_index_sha256"]),"new incremental HTTP protocol/kind mismatch")
    require(manifest["first_receipt_preserved"]is True and manifest["proof_complete_availability_preserved"]is True
        and all(manifest[key]is False for key in("future_identity_enrichment_used","ground_truth_used","model_fitted","live_inference_claimed")),
        "incremental HTTP receipt/scope claims invalid")
    inventory=manifest["files_sha256"];require(isinstance(inventory,dict)and len(inventory)<=20000,"bounded incremental HTTP complete inventory required")
    if expected_inventory is not None:require(inventory==expected_inventory,"reserved incremental HTTP inventory differs")
    if expected_windows_sha256 is not None:require(inventory.get("windows.jsonl")==expected_windows_sha256,"reserved incremental HTTP windows differ")
    actual=set()
    for path in root.rglob("*"):
        shared.protected._canonical(path,directory=path.is_dir())
        if path.is_file():actual.add(path.relative_to(root).as_posix())
    require(actual==set(inventory)|{"manifest.json"},"exact incremental HTTP prepared inventory required")
    payloads={}
    for name,digest in inventory.items():
        require(isinstance(name,str)and not Path(name).is_absolute()and'\\'not in name
            and all(part not in{'','.','..'}for part in name.split('/')),"unsafe incremental HTTP payload path")
        limit=min(MAX_CAPTURE,(root/name).lstat().st_size)
        payloads[name]=shared.read_file(root/name,digest,limit)
    require(sum(map(len,payloads.values()))<=MAX_CAPTURE,"incremental HTTP prepared capacity exceeded")
    rows,profile,native,authorization,derived=reconstruct(payloads,manifest)
    names={"profile.json","source/manifest.json","publication-receipt.json",*TERMINAL_NAMES.values(),*("source/"+name for name in manifest["source_inventory"]),
           *("public-"+name for name in PUBLIC_NAMES|{"publication.json"})}
    for pair in manifest["clocks"]:names.update(pair.values())
    require(set(inventory)==names|set(derived)and all(payloads[name]==raw for name,raw in derived.items())
        and manifest["event_count"]==sum(len(row['events'])for row in rows)and manifest["window_count"]==len(rows),
        "incremental HTTP windows/context/availability differ from independent source replay")
    captures=[{"manifest_sha256":manifest["source_manifest_sha256"]}]
    require(manifest["captures"]==captures and manifest["coverage_quality"]==COVERAGE,
        "incremental HTTP lineage/coverage claim differs")
    return rows,profile,native,manifest,authorization
