"""Offline preparation/annotation of ONE completed protected cohort capture.

Scientific Python only; no operator imports, Paramiko, traffic or model calls.
Public entry writes only NEW private output on F:. Existing capsules are never
edited. Failed captures are not promoted into a corpus entry.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import stat
import sys
import uuid

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]
if str(LAB) not in sys.path:sys.path.insert(0, str(LAB))
import corporate_train as training
SPEC = importlib.util.spec_from_file_location("cohort_independent_case_annotation", HERE/"annotate_case.py")
annotation = importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(annotation)
PARTITIONS = {"tr": "train", "va": "validation", "te": "test"}


def sha(raw):return hashlib.sha256(raw).hexdigest()


def read(path, expected=None, *, public_profile=False, maximum=32*1024*1024, allow_empty=False):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:raise ValueError("canonical pinned input required")
    for item in (path, *path.parents):
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0)&0x400:raise ValueError("reparse input refused")
        if not public_profile and (item/".git").exists():raise ValueError("private source must remain outside Git")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not (0 if allow_empty else 1) <= info.st_size <= maximum:raise ValueError("bounded single-link input required")
    raw = path.read_bytes()
    if expected is not None and (not training._digest(expected) or sha(raw) != expected):raise ValueError("independent input pin mismatch")
    return raw


def write(path, value):
    with Path(path).open("xb") as stream:stream.write(annotation.encoded(value))


def _child(root, name, pins):
    path = root/name;raw = read(path);pins[name] = sha(raw)
    return training.strict_json(raw)


def _control(path, expected):
    if not training._digest(expected):raise ValueError("explicit original control receipt pin required")
    path = Path(path);raw = read(path, expected);value = training.strict_json(raw)
    if (value.get("schema_version") != 1 or value.get("kind") != "operator_case_control_not_observed_truth"
            or value.get("status") != "original_case_captures_complete" or value.get("ground_truth_created") is not False
            or value.get("model_fitted") is not False or Path(value.get("control_root", "")) != path.parent):
        raise ValueError("completed original cohort capture required")
    identifier = value.get("case_id")
    if not isinstance(identifier, str) or re.fullmatch(r"(?:tr|va|te)-(?:0[1-9]|1[0-3])", identifier) is None:raise ValueError("one formal cohort case required")
    if str(uuid.UUID(value["case_uuid"])) != value["case_uuid"] or not training._digest(value.get("publication_manifest_sha256")):
        raise ValueError("case UUID and shared publication pin required")
    return value


def _inputs(report, control_root, profile_copy, profile_sha, api_pins, input_pins):
    plan = _child(control_root, "operator-case-plan-not-observed-truth.json", input_pins)
    # The existing Windows driver copies the exact parsed private plan using
    # the original pretty serializer, with platform CRLF. The protected EVE
    # pin is its LF form. Keep the original COPY bytes pinned separately.
    original_plan = read(control_root/"operator-case-plan-not-observed-truth.json").replace(b"\r\n", b"\n")
    input_pins["protected_publication_case_plan"] = report["case_plan_sha256"]
    if (sha(original_plan) != report["case_plan_sha256"] or plan.get("case_id") != report["case_id"]
            or plan.get("partition") != PARTITIONS[report["case_id"][:2]] or plan.get("scheduled_start_epoch") != report.get("run_start_reference_epoch")):
        raise ValueError("case plan/publication/origin association differs")
    channel, _, action = annotation._plan(plan)
    interval = _child(control_root, "stimulus-interval-not-observed-truth.json", input_pins)
    annotation._interval(interval)
    captures = report.get("captures")
    if not isinstance(captures, list) or not captures:raise ValueError("original capture inventory required")
    origin = report["run_start_reference_epoch"]
    if type(origin) not in (int, float) or not math.isfinite(origin):raise ValueError("finite unchanged campaign origin required")
    if channel == "http":
        controller = _child(control_root, "client-control-not-observation.json", input_pins)
        expected_phases = ["warmup", "final"] if action in {"route_probe", "credential_probe"} else ["final"]
        if [c.get("phase") for c in captures] != expected_phases or any(c.get("channel") != "http" for c in captures):raise ValueError("exact ordered actual API captures required")
        if api_pins is None:raise ValueError("independently pinned current API source revision required")
        profile = training.strict_json(read(profile_copy, profile_sha));issuer = profile["native_authorization_contract"]
        for capture in captures:
            if Path(capture["manifest_path"]) != Path(capture["capture_path"])/"manifest.json":raise ValueError("capture manifest directory differs")
            captured = training.strict_json(read(capture["manifest_path"], capture["manifest_sha256"]))
            if captured["reference_received_epoch"] != capture["reference_received_epoch"]:raise ValueError("original API receipt differs")
        index = {"schema_version": 2, "kind": "independently_pinned_api_authorization_preparation_inputs_v2",
            "profile": str(profile_copy), "profile_sha256": profile_sha, "issuer_id": issuer["issuer_id"],
            "public_key_sha256": issuer["public_key_sha256"], "reference_epoch": origin, "source_pins": api_pins,
            "captures": [{"directory": c["capture_path"], "manifest_sha256": c["manifest_sha256"]} for c in captures]}
        phases = {"action_interval": interval}
        if len(captures) == 2:
            phases.update(warmup_acquisition={key: captures[0][key] for key in ("manifest_sha256", "reference_received_epoch")},
                separation_wait=_child(control_root, "warmup-actual-receipt-separation.json", input_pins))
        return plan, controller, index, phases, annotation.HTTP_KIND
    controller = _child(control_root, "client-control-not-native-evidence.json", input_pins)
    if len(captures) != 1 or captures[0].get("channel") != "native":raise ValueError("one original native capture required")
    capture = captures[0];native = training.strict_json(read(capture["receipt_path"], capture["receipt_sha256"]))
    if (native.get("status") != "actual_raw_capture_complete" or native.get("callback_completed") is not True
            or native.get("run_start_reference_epoch") != origin or native.get("raw_root") != capture["raw_root"]
            or native.get("targets") != capture.get("targets") or set(native["targets"]) != {"DMZ", "INTERNAL"}):
        raise ValueError("complete original two-asset native acquisition required")
    sources = []
    for asset in ("DMZ", "INTERNAL"):
        root = Path(native["raw_root"])/asset.lower();target = native["targets"][asset]
        captured = read(root/"capture.json", target["capture_manifest_sha256"])
        clock, receipt = read(root/"clock-calibration.json"), read(root/"operator-receipt.json")
        sources.append({"capture": str(root/"capture.json"), "capture_sha256": sha(captured),
            "clock": str(root/"clock-calibration.json"), "clock_sha256": sha(clock),
            "receipt": str(root/"operator-receipt.json"), "receipt_sha256": sha(receipt)})
    index = {"schema_version": 2, "kind": "independently_pinned_native_authorization_inputs_v2", "profile": str(profile_copy),
        "profile_sha256": profile_sha, "run_start_epoch": origin, "sources": sources}
    return plan, controller, index, {"action_interval": interval}, annotation.NATIVE_KIND


def _groups(plan, loaded, prepared, publication_sha):
    rows, _, snapshot, manifest, admission = loaded
    identities = {"principal:"+v for v in plan["source_identity_group"]}
    sessions = {"family_sha256:"+sha(r["family_id"].encode()) for r in rows}
    for assessment in admission.assessments_by_event.values():
        if assessment.available:identities.add("principal:"+assessment.to_dict()["principal_id"])
    if snapshot is not None:
        sessions.update("native_session:"+f["session_id"] for f in snapshot.facts)
        for detail in admission.provenance.get("events", {}).values():
            principal = detail.get("actual_transport_assessment", {}).get("principal_id")
            if principal:identities.add("principal:"+principal)
            peer = detail.get("original_actor_certificate_sha256")
            if peer:identities.add("certificate:"+peer)
        for descriptor in manifest["sources"]:
            raw = read(prepared/descriptor["raw_files"]["journal.jsonl"], manifest["files_sha256"][descriptor["raw_files"]["journal.jsonl"]], allow_empty=True)
            for line in raw.splitlines():
                envelope = training.strict_json(training.strict_json(line)["MESSAGE"])
                peer = envelope.get("authenticator", {}).get("peer_certificate_sha256")
                if peer:identities.add("certificate:"+peer)
    else:
        last = manifest["captures"][-1]["prefix"]+"/requests.jsonl"
        raw = read(prepared/last, manifest["files_sha256"][last])
        for line in raw.splitlines():
            row = training.strict_json(line)
            for session in (row["session_before"], row["session_after"]):
                if session is not None:
                    sessions.add("api_session:"+session["session_id"])
                    if session["principal"] is not None:identities.add("principal:"+session["principal"])
    split = plan["case_id"][:2]
    if any(re.fullmatch(r"principal:(?:emp|qa|dmz_svc)_(?:tr|va|te)", v) and not v.endswith("_"+split) for v in identities):
        raise ValueError("actual source identity crosses the predeclared identity cohort")
    return {"capture": sorted({c["manifest_sha256"] for c in manifest["captures"]}), "session": sorted(sessions),
        "identity": sorted(identities), "campaign": [publication_sha+":identity-cohort:"+split]}


def _prepare_case(control_receipt, control_sha256, *, profile, profile_sha256, output, api_source_pins=None, api_source_pins_sha256=None):
    report = _control(control_receipt, control_sha256);control_root = Path(control_receipt).parent
    output = Path(output);training._check_output(output)
    if not training._digest(profile_sha256) or api_source_pins is not None and not training._digest(api_source_pins_sha256):
        raise ValueError("explicit reviewed profile and API revision pins required")
    profile_raw = read(profile, profile_sha256, public_profile=True);training._no_truth(training.strict_json(profile_raw))
    api_pins = training.strict_json(read(api_source_pins, api_source_pins_sha256)) if api_source_pins is not None else None
    output.mkdir(mode=0o700);input_pins = {"control_receipt": control_sha256, "public_profile": profile_sha256}
    if api_source_pins is not None:input_pins["api_source_pins"] = api_source_pins_sha256
    try:
        # Copy this reviewed PUBLIC profile before the private-payload guard.
        profile_copy = output/"profile.json"
        with profile_copy.open("xb") as stream:stream.write(profile_raw)
        plan, controller, index, phases, kind = _inputs(report, control_root, profile_copy, profile_sha256, api_pins, input_pins)
        write(output/"input-index.json", index);index_pin = sha((output/"input-index.json").read_bytes())
        preparer = training._authorization_preparer(kind);prepared = output/"prepared"
        result = preparer.prepare(output/"input-index.json", index_pin, prepared, window_seconds=1.)
        manifest_path = prepared/"manifest.json";manifest = training.strict_json(read(manifest_path, result["manifest_sha256"]))
        entry = {"capture_id": report["case_uuid"], "partition": plan["partition"], "prepared_manifest": str(manifest_path),
            "prepared_manifest_sha256": result["manifest_sha256"], "windows": str(prepared/"windows.jsonl"),
            "windows_sha256": manifest["files_sha256"]["windows.jsonl"], "payload_artifacts": manifest["files_sha256"]}
        loaded = training.load_authorized_observations(entry)
        entry["groups"] = _groups(plan, loaded, prepared, report["publication_manifest_sha256"])
        annotation_result = annotation.publish_case(entry, plan, controller, phase_receipts=phases, output=output/"annotations", input_pins=input_pins)
        entry.update(labels=annotation_result["labels"], labels_sha256=annotation_result["labels_sha256"])
        # Preserve exact derived bytes and complete inventory after annotation.
        training.load_observations(entry)
        write(output/"entry.json", entry);entry_pin = sha((output/"entry.json").read_bytes())
        proof = training.strict_json(read(annotation_result["verification_receipt"], annotation_result["verification_receipt_sha256"]))
        states = [v["state_label"] for v in proof["ground_truth"]]
        counts = None if plan["partition"] == "test" else {"known": sum(v is not None for v in states), "unknown": sum(v is None for v in states),
            "state_counts": {"q"+str(i): states.count(i) for i in range(6)}}
        receipt = {"schema_version": 1, "kind": "completed_case_preparation_and_independent_annotation",
            "status": "prepared_and_annotated" if proof["status"] == "confirmed" else "prepared_annotation_refused_preserved",
            "case_id": report["case_id"], "case_uuid": report["case_uuid"], "partition": plan["partition"],
            "entry_path": str(output/"entry.json"), "entry_sha256": entry_pin, "control_receipt": {"path": str(control_receipt), "sha256": control_sha256},
            "shared_publication_manifest_sha256": report["publication_manifest_sha256"],
            "shared_platform": {"platform_id": "existing-seven-node-eve-ng-lab02", "shared_across_partitions": True},
            "validation_design": {"mode": "identity_held_out_shared_scenarios_time_platform", "identity_cohort": report["case_id"][:2],
                "campaign_group_semantics": "shared_publication_identity_cohort_not_independent_campaign", "unseen_scenario_families_claimed": False, "independent_organizations_claimed": False},
            "annotation_verification": {"path": annotation_result["verification_receipt"], "sha256": annotation_result["verification_receipt_sha256"], "status": proof["status"]},
            "observation_counts": {"events": manifest["event_count"], "windows": manifest["window_count"]}, "annotation_counts": counts,
            "test_annotation_counts_sealed": plan["partition"] == "test", "prepared_capsule": {"path": str(prepared), "manifest_sha256": result["manifest_sha256"]},
            "public_profile": {"path": str(profile_copy), "sha256": profile_sha256}, "input_pins": input_pins,
            "model_predictions_used": False, "source_inputs_modified": False}
        write(output/"preparation-receipt.json", receipt)
        return {"status": receipt["status"], "entry": entry, "entry_path": str(output/"entry.json"), "entry_sha256": entry_pin,
            "preparation_receipt": str(output/"preparation-receipt.json"), "preparation_receipt_sha256": sha((output/"preparation-receipt.json").read_bytes())}
    except Exception as error:
        write(output/"preparation-failure.json", {"status": "failed_or_refused_preserved", "exception_type": type(error).__name__, "source_inputs_modified": False})
        raise


def prepare_case(control_receipt, control_sha256, *, profile, profile_sha256, output, api_source_pins=None, api_source_pins_sha256=None):
    if Path(output).drive.casefold() != "f:":raise ValueError("all private preparation outputs must be on F:")
    return _prepare_case(control_receipt, control_sha256, profile=profile, profile_sha256=profile_sha256, output=output,
        api_source_pins=api_source_pins, api_source_pins_sha256=api_source_pins_sha256)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("control-receipt", "control-sha256", "profile", "profile-sha256", "output"):parser.add_argument("--"+name, required=True)
    parser.add_argument("--api-source-pins");parser.add_argument("--api-source-pins-sha256");args = parser.parse_args()
    print(json.dumps(prepare_case(args.control_receipt, args.control_sha256, profile=args.profile, profile_sha256=args.profile_sha256,
        output=args.output, api_source_pins=args.api_source_pins, api_source_pins_sha256=args.api_source_pins_sha256), sort_keys=True))


if __name__ == "__main__":main()
