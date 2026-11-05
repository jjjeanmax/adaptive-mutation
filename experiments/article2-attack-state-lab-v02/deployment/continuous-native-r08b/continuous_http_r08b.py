"""New HTTP r08b wrapper: protected V2 file prefixes, honest proof availability.

The unchanged V2 loader proves source rows and LDAP sessions first. This new
kind additionally waits for independently acquired public context/event-clock
capsules and the original post-acquisition clock samples. Original raw receipt
and mapped occurrence remain separate and unchanged. No HTTP-to-native join.
"""
from __future__ import annotations

import copy
from pathlib import Path
import tempfile

import authz_context
from authorization_evidence import verified_context_admission
from enterprise_context import build_windows
from continuous_native_evidence import acquisition, closed, finite, read_clocks, require, v2
from public_entity_r08b import binding

KIND = "measured_http_prefix_proof_complete_authorization_r08b"
INDEX_KIND = "independently_pinned_continuous_http_inputs_r08b"
OLD_KIND = "measured_api_authorization_snapshot_first_receipts_v2"
PUBLIC_NAMES = {"registry.json", "issuer.pub"}
PUBLIC_PATHS = {"registry.json": "/etc/lab02-api-v2/registry.json", "issuer.pub": "/etc/lab02-api-v2/issuer.pub"}
DERIVED = {"windows.jsonl", "http-provenance.json"}


def _public(files, receipt_raw, profile, reference, boot):
    header = v2.strict_json(files["publication.json"])
    closed(header, {"schema_version", "kind", "asset_id", "boot_id", "files_sha256",
                    "protected_custody_before", "protected_custody_after"})
    require(header["schema_version"] == 1 and header["kind"] == "root_api_publication_snapshot_r08b"
            and header["asset_id"] == "DMZ.API" and header["boot_id"] == boot,
            "actual protected HTTP context publication boot/asset mismatch")
    require(set(files) == PUBLIC_NAMES|{"publication.json"} and set(header["files_sha256"]) == PUBLIC_NAMES
            and header["protected_custody_before"] == header["protected_custody_after"]
            and set(header["protected_custody_before"]) == PUBLIC_NAMES, "HTTP context publication changed or inventory differs")
    for name in PUBLIC_NAMES:
        meta = header["protected_custody_before"][name]
        closed(meta, {"path", "uid", "gid", "mode", "device", "inode", "bytes", "sha256"})
        require(meta["path"] == PUBLIC_PATHS[name] and meta["uid"] == 0 and type(meta["mode"]) is int
                and meta["mode"] in {0o640, 0o644} and meta["bytes"] == len(files[name])
                and meta["sha256"] == v2.sha(files[name]) == header["files_sha256"][name]
                and all(type(meta[k]) is int and meta[k] >= 0 for k in ("uid", "gid", "device", "inode", "bytes")),
                "actual protected HTTP context custody mismatch")
    contract = profile["native_authorization_contract"]
    registry = authz_context.verify_registry(files["registry.json"], files["issuer.pub"], expected_issuer=contract["issuer_id"],
        expected_public_key_sha256=contract["public_key_sha256"])
    receipt = v2.strict_json(receipt_raw)
    closed(receipt, {"schema_version", "kind", "reference_clock_id", "asset_id", "boot_id", "files"})
    require(receipt["schema_version"] == 1 and receipt["kind"] == "first_complete_api_publication_acquisition_r08b"
            and set(receipt["files"]) == set(files), "actual HTTP publication acquisition inventory required")
    times = []
    for name, item in receipt["files"].items():
        closed(item, {"sha256", "bytes", "reference_before_epoch", "reference_received_epoch", "qpc_duration_ns"})
        require(item["sha256"] == v2.sha(files[name]) and item["bytes"] == len(files[name]), "HTTP publication receipt pin mismatch")
        times.append(acquisition({**item, **{k:receipt[k] for k in ("reference_clock_id", "asset_id", "boot_id")}},
                                 clock_id=reference, asset="DMZ.API", boot=boot))
    return registry, max(times)


def reconstruct(payloads, manifest):
    import continuous_native_r08b as shared
    old = v2.strict_json(payloads["api-v2/manifest.json"])
    require(old.get("kind") == OLD_KIND and v2.sha(payloads["api-v2/manifest.json"]) == manifest["protected_api_manifest_sha256"]
            and old["files_sha256"] == manifest["protected_api_inventory"], "original protected HTTP capsule inventory mismatch")
    with tempfile.TemporaryDirectory(prefix="continuous-http-readmission-") as directory:
        root = Path(directory)
        for name in {"manifest.json", *old["files_sha256"]}:
            require(not Path(name).is_absolute() and "\\" not in name and all(p not in {"", ".", ".."} for p in name.split("/")),
                    "unsafe protected HTTP source path")
            path = root/name;path.parent.mkdir(parents=True, exist_ok=True);path.write_bytes(payloads["api-v2/"+name])
        rows, profile, native, old_manifest, admitted = shared.protected.load_authorized_observations({
            "prepared_manifest": str(root/"manifest.json"), "prepared_manifest_sha256": manifest["protected_api_manifest_sha256"],
            "payload_artifacts": old["files_sha256"], "windows_sha256": old["files_sha256"]["windows.jsonl"]})
        require(native is None, "HTTP prefix cannot enroll kernel native observations")
        preparer = shared.protected._authorization_preparer(OLD_KIND)
        reference = shared.clock_id(profile);origin = finite(old["run_start_epoch"])
        require(origin == manifest["run_start_epoch"] and old["window_seconds"] == manifest["window_seconds"], "HTTP wrapper clock grid changed")
        metadata = v2.strict_json(payloads["api-v2/"+old["captures"][0]["prefix"]+"/producer.json"])
        boot = metadata["boot_id"]
        public_files = {name:payloads["public-"+name] for name in PUBLIC_NAMES|{"publication.json"}}
        registry, public_received = _public(public_files, payloads["publication-receipt.json"], profile, reference, boot)
        clock_pairs = []
        for item in manifest["clocks"]:
            closed(item, {"clock", "receipt"});clock_pairs.append((payloads[item["clock"]], payloads[item["receipt"]]))
        clocks = read_clocks(clock_pairs, clock_id=reference, asset="INTERNAL", boot=boot)
        original_events = {event["event_id"]:event for row in rows for event in row["events"]}
        original_bindings = v2.strict_json(payloads["api-v2/bindings.json"])["bindings"]
        by_binding = {value["selector"]["event_id"]:value for value in original_bindings}
        events, provenance, entities, seen = [], {}, {}, set()
        for item in old["captures"]:
            source, actual_rows, _ = preparer.load_capture(root/item["prefix"], item["manifest_sha256"],
                source_pins=old["source_pins"], issuer_id=old["issuer_id"], public_key_sha256=old["public_key_sha256"])
            require(source["producer"]["registry_sha256"] == registry.registry_sha256
                    and (root/item["prefix"]/"registry.json").read_bytes() == public_files["registry.json"]
                    and (root/item["prefix"]/"issuer.pub").read_bytes() == public_files["issuer.pub"],
                    "independent HTTP publication differs from actual authenticated producer")
            raw_received = finite(source["reference_received_epoch"])
            old_clock_received = max(sample["receive_wall_ns"] for sample in source["clock_samples"])/1e9
            for raw_row, computed in actual_rows:
                access = raw_row["access"];raw_epoch = finite(access["time"])
                for kind in computed:
                    event_id = "api-v2-"+preparer.contract.digest((kind+"|"+preparer.contract.evidence_ref(
                        source["producer"]["producer_id"], access["request_id"])).encode())[:32]
                    if event_id in seen:continue
                    seen.add(event_id)
                    candidates = [clock for clock in clocks if clock["measured"]["valid_raw_start_epoch"] <= raw_epoch
                                  <= raw_epoch+access["request_time"] <= clock["measured"]["valid_raw_end_epoch"]]
                    require(bool(candidates), "HTTP event is outside independently measured source-clock scope")
                    clock = candidates[0];measured = clock["measured"]
                    old_mapping = source["clock_mapping"]
                    require(abs(old_mapping["target_to_reference_offset_s"]-measured["offset_s"])
                        <= old_mapping["midpoint_uncertainty_s"]+measured["uncertainty_s"],
                        "HTTP original mapping disagrees with independent event-clock interval")
                    available = max(raw_received, old_clock_received, public_received, clock["available_epoch"])
                    event = copy.deepcopy(original_events[event_id]);event["received_s"] = available-origin
                    occurred = origin+event["occurred_s"]
                    require(abs(occurred-(raw_epoch+old_mapping["target_to_reference_offset_s"])) < 1e-6,
                            "HTTP mapped occurrence changed from original protected source")
                    require(origin <= occurred <= available, "HTTP event proof availability precedes occurrence")
                    events.append(event)
                    actual = by_binding.get(event_id)
                    session = raw_row["session_after"]
                    # Actual LDAP session principal, not attempted_account and
                    # not a registry approval flag. The unchanged source
                    # admission already replays its successful login lineage.
                    principal = session["principal"] if session is not None else None
                    authenticated = actual is not None and principal is not None and bool(session["authentication_ref"])
                    entities[event_id] = binding(namespace="http_ldap_session_r08b", principal=principal if authenticated else None,
                        certificate=None, issuer=actual["issuer_sensor_id"] if actual else None,
                        session=actual["server_session_id"] if actual else None, scope=event["target"],
                        resolved=actual is not None, evidence_refs=[session["authentication_ref"] if authenticated else None,
                            preparer.contract.evidence_ref(source["producer"]["producer_id"], access["request_id"])])
                    provenance[event_id] = {"raw_first_receipt_epoch": raw_received, "proof_complete_first_receipt_epoch": available,
                        "reference_clock_id": reference, "clock_uncertainty_s": max(measured["uncertainty_s"], old_mapping["midpoint_uncertainty_s"]),
                        "source_clock_sha256": clock["clock_sha256"], "clock_receipt_sha256": clock["clock_receipt_sha256"],
                        "original_post_acquisition_clock_available_epoch": old_clock_received,
                        "public_context_first_complete_epoch": public_received, "original_mapped_occurred_epoch": occurred,
                        "original_raw_source_epoch": raw_epoch, "source_raw_manifest_sha256": item["manifest_sha256"],
                        "raw_source_row_sha256": v2.sha(v2.canonical(raw_row)), "assessment": admitted.assessments_by_event[event_id].to_dict(),
                        "first_raw_receipt_retimed": False, "future_context_backfill_used": False}
        require(seen == set(original_events), "complete protected HTTP event inventory differs")
    windows = build_windows(events, window_seconds=old["window_seconds"], identity_enrichment={"bindings":original_bindings},
                            trusted_proxies=(preparer.contract.PROXY+"/32",))
    for row in windows:row["run_start_epoch"] = origin
    proof = {"schema_version":1, "kind":KIND, "events":provenance, "public_entity_bindings":entities,
             "reference_clock_id":reference, "raw_first_receipts_preserved":True, "live_computation_at_receipt_claimed":False}
    authorization = verified_context_admission(windows, profile, dict(admitted.assessments_by_event), proof)
    derived = {"windows.jsonl":b"".join(shared.encoded(row) for row in windows), "http-provenance.json":shared.encoded(proof)}
    return windows, profile, None, authorization, derived


def prepare(index_path, pin, output):
    import continuous_native_r08b as shared
    shared.protected._check_output(output)
    index = v2.strict_json(shared.read_file(index_path, pin, 1024*1024))
    closed(index, {"schema_version", "kind", "protocol_sha256", "protected_api", "publication", "publication_receipt", "clocks"})
    require(index["schema_version"] == 1 and index["kind"] == INDEX_KIND and index["protocol_sha256"] == shared.PROTOCOL_SHA256,
            "independently pinned new HTTP wrapper input required")
    source = index["protected_api"];closed(source, {"manifest", "payload_artifacts", "windows_sha256"})
    descriptor = shared.descriptor(source["manifest"]);base = Path(descriptor["path"]).parent
    old_raw = shared.read_file(descriptor["path"], descriptor["sha256"], 1024*1024);old = v2.strict_json(old_raw)
    require(old.get("kind") == OLD_KIND and old["files_sha256"] == source["payload_artifacts"]
            and old["files_sha256"]["windows.jsonl"] == source["windows_sha256"], "reserved protected HTTP source mismatch")
    payloads = {"api-v2/manifest.json":old_raw}
    for name, digest in old["files_sha256"].items():
        require(not Path(name).is_absolute() and "\\" not in name and all(part not in {"", ".", ".."} for part in name.split("/")),
                "unsafe protected API payload path")
        payloads["api-v2/"+name] = shared.read_file(base/name,digest,shared.MAX_PAYLOAD)
    publication = shared.descriptor(index["publication"]);raw = shared.read_file(publication["path"],publication["sha256"],65536)
    payloads["public-publication.json"] = raw;header = v2.strict_json(raw)
    require(set(header["files_sha256"]) == PUBLIC_NAMES, "HTTP public context exact inventory required")
    for name,digest in header["files_sha256"].items():
        payloads["public-"+name] = shared.read_file(Path(publication["path"]).parent/name,digest,131072)
    receipt = shared.descriptor(index["publication_receipt"])
    payloads["publication-receipt.json"] = shared.read_file(receipt["path"],receipt["sha256"],131072)
    require(isinstance(index["clocks"],list) and 1 <= len(index["clocks"]) <= 150,"bounded HTTP measured clocks required")
    clocks=[]
    for ordinal,pair in enumerate(index["clocks"]):
        closed(pair,{"clock","receipt"});target={}
        for key in pair:
            source = shared.descriptor(pair[key]);name=f"clock-{ordinal:03d}-{key}.json"
            payloads[name] = shared.read_file(source["path"],source["sha256"],1024*1024);target[key]=name
        clocks.append(target)
    manifest={"schema_version":2,"kind":KIND,"protocol_sha256":index["protocol_sha256"],"input_index_sha256":pin,
        "protected_api_manifest_sha256":descriptor["sha256"],"protected_api_inventory":old["files_sha256"],
        "run_start_epoch":old["run_start_epoch"],"window_seconds":old["window_seconds"],"clocks":clocks,
        "first_receipt_preserved":True,"proof_complete_availability_preserved":True,"ground_truth_used":False,"model_fitted":False,
        "future_identity_enrichment_used":False,"live_inference_claimed":False,"captures":old["captures"],
        "coverage_quality":{"positive_observed_prefix":True,"whole_behavior":"unobserved","healthy_idle_proved":False,
                            "state_path_admitted":False,"stream_discontinuity":False}}
    rows,_,_,_,derived = reconstruct(payloads,manifest);payloads.update(derived)
    require(sum(map(len,payloads.values())) <= shared.MAX_PAYLOAD,"HTTP wrapper complete payload capacity exceeded")
    manifest.update(event_count=sum(len(row["events"])for row in rows),window_count=len(rows),
                    files_sha256={name:v2.sha(raw)for name,raw in payloads.items()})
    raw_manifest=shared.encoded(manifest)
    with tempfile.TemporaryDirectory(prefix="continuous-http-verification-")as directory:
        root=Path(directory)
        for name,raw in {**payloads,"manifest.json":raw_manifest}.items():
            path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
        load_prepared(root.resolve(),v2.sha(raw_manifest),expected_inventory=manifest["files_sha256"])
    destination=shared.protected._new_output(output)
    for name,raw in {**payloads,"manifest.json":raw_manifest}.items():
        path=destination/name;path.parent.mkdir(parents=True,exist_ok=True)
        with path.open("xb")as stream:stream.write(raw)
    return {"status":KIND,"manifest_sha256":v2.sha(raw_manifest),"windows_sha256":manifest["files_sha256"]["windows.jsonl"],
            "payload_artifacts":manifest["files_sha256"],"events":manifest["event_count"],"windows":len(rows)}


def load_prepared(root,pin,*,expected_inventory=None,expected_windows_sha256=None):
    import continuous_native_r08b as shared
    root=shared.protected._canonical(root,directory=True);manifest=v2.strict_json(shared.read_file(root/"manifest.json",pin,1024*1024))
    closed(manifest,{"schema_version","kind","protocol_sha256","input_index_sha256","protected_api_manifest_sha256",
        "protected_api_inventory","run_start_epoch","window_seconds","clocks","first_receipt_preserved",
        "proof_complete_availability_preserved","ground_truth_used","model_fitted","future_identity_enrichment_used",
        "live_inference_claimed","captures","coverage_quality","event_count","window_count","files_sha256"})
    require(manifest["schema_version"]==2 and manifest["kind"]==KIND and manifest["protocol_sha256"]==shared.PROTOCOL_SHA256
        and shared.protected._digest(manifest["input_index_sha256"]),"new protected HTTP wrapper version/protocol required")
    require(manifest["first_receipt_preserved"]is True and manifest["proof_complete_availability_preserved"]is True
        and all(manifest[key]is False for key in("ground_truth_used","model_fitted","future_identity_enrichment_used","live_inference_claimed")),
        "HTTP wrapper scope/availability claims invalid")
    inventory=manifest["files_sha256"];require(isinstance(inventory,dict)and len(inventory)<=2048,"bounded HTTP payload inventory required")
    if expected_inventory is not None:require(inventory==expected_inventory,"reserved HTTP wrapper inventory differs")
    if expected_windows_sha256 is not None:require(inventory.get("windows.jsonl")==expected_windows_sha256,"reserved HTTP windows differ")
    actual=set()
    for path in root.rglob("*"):
        shared.protected._canonical(path,directory=path.is_dir())
        if path.is_file():actual.add(path.relative_to(root).as_posix())
    require(actual==set(inventory)|{"manifest.json"},"HTTP wrapper exact full inventory required")
    payloads={}
    for name,digest in inventory.items():
        require(isinstance(name,str)and not Path(name).is_absolute()and "\\"not in name
            and all(part not in{"",".",".."}for part in name.split("/")),"unsafe HTTP wrapper payload")
        payloads[name]=shared.read_file(root/name,digest,shared.MAX_PAYLOAD)
    require(sum(map(len,payloads.values()))<=shared.MAX_PAYLOAD,"HTTP complete payload capacity exceeded")
    rows,profile,native,authorization,derived=reconstruct(payloads,manifest)
    old_names={"api-v2/manifest.json",*("api-v2/"+name for name in manifest["protected_api_inventory"])}
    raw_names=old_names|{"public-"+name for name in PUBLIC_NAMES|{"publication.json"}}|{"publication-receipt.json"}
    for pair in manifest["clocks"]:raw_names.update(pair.values())
    require(set(inventory)==raw_names|DERIVED and all(payloads[name]==raw for name,raw in derived.items())
        and manifest["event_count"]==sum(len(row["events"])for row in rows)and manifest["window_count"]==len(rows),
        "HTTP derived availability/context differs from independent source replay")
    old=v2.strict_json(payloads["api-v2/manifest.json"])
    require(manifest["captures"]==old["captures"] and manifest["coverage_quality"]=={"positive_observed_prefix":True,
        "whole_behavior":"unobserved","healthy_idle_proved":False,"state_path_admitted":False,"stream_discontinuity":False},
        "HTTP original capture lineage/coverage changed")
    return rows,profile,native,manifest,authorization
