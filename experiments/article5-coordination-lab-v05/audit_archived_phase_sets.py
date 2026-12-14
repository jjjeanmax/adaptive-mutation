#!/usr/bin/env python3
"""Passive adapter audit of already saved Lab02 phase-set outputs.

No phase observer, agent, stand, workload or mutation is run.  The 96 registered
stage checkpoints are located using the archived call/return bounds.  The
adapter receives only the frozen public delivery and a child identity from the
public enrollment.  Private purpose, reference phase and future outcome never
enter its input.  This is compatibility evidence, not a new experimental series.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import statistics
from collections import Counter
from pathlib import Path

try:
    from .adapters import ADAPTER_VERSION, check_archived_link_delivery
except ImportError:
    from adapters import ADAPTER_VERSION, check_archived_link_delivery


PRIMARY_ARM = "context_and_queue"
PUBLIC_DELIVERY_FIELDS = ("arm", "child", "issued_ns", "phases", "reasons", "received_ns", "tick_ns")


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def require(condition, label: str) -> None:
    if not condition:
        raise ValueError(label)


def read_json(path: Path) -> dict:
    return json.loads(path.read_bytes())


def audit(source_dir: Path) -> tuple[dict, list[dict]]:
    source_dir = source_dir.resolve()
    manifest = read_json(source_dir / "manifest.json")
    protocol = read_json(source_dir / "protocol.json")
    original = read_json(source_dir / "result.json")
    registration_raw = (source_dir / "registration.json").read_bytes()
    registration = json.loads(registration_raw)
    registration_hash = sha256(registration_raw)
    require(protocol["version"] == "lab02.linked-file-transaction/1", "source schema")
    require(PRIMARY_ARM in protocol["arms"], "registered primary arm")
    require(registration["sha256"]["workflow_phase_link_trial/protocol.json"]
            == sha256((source_dir / "protocol.json").read_bytes()), "registered protocol bytes")
    for entry in manifest["files"]:
        path = (source_dir / entry["local_path"]).resolve()
        require(path.is_relative_to(source_dir), "manifest path outside source directory")
        raw = path.read_bytes()
        require(len(raw) == entry["bytes"] and sha256(raw) == entry["sha256"], "manifest bytes: " + entry["local_path"])
        git_blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require(git_blob == entry["git_blob_sha1"], "manifest git blob: " + entry["local_path"])
    for name, digest in original["sha256"].items():
        require(Path(name).name == name, "raw source filename")
        require(sha256((source_dir / "measured" / name).read_bytes()) == digest, "original raw hash: " + name)

    rows_out, reasons, observed_sets = [], Counter(), Counter()
    deliveries_count = 0
    period = protocol["period_ms"] * 1_000_000
    for session in range(protocol["sessions"]):
        prediction_name = f"pred-{session:02}.json.gz"
        reference_name = f"ref-{session:02}.json"
        prediction_raw = gzip.decompress((source_dir / "measured" / prediction_name).read_bytes())
        prediction = json.loads(prediction_raw)
        reference = read_json(source_dir / "measured" / reference_name)
        require(reference["pred_sha256"] == sha256(prediction_raw), f"uncompressed prediction binding {session}")
        require(prediction["registration_sha256"] == registration_hash, f"prediction registration {session}")
        require(prediction["commit"] == manifest["trial_preregistration_commit"], f"prediction commit {session}")
        require(prediction["sid"] == reference["sid"] and prediction["parent_task"] == reference["parent_task"], f"reference identity {session}")
        grid = [prediction["origin_ns"] + k * period for k in range(1, protocol["ticks"] + 1)]
        deliveries = {}
        for delivery in prediction["deliveries"]:
            key = delivery["arm"], delivery["tick_ns"]
            require(delivery["arm"] in protocol["arms"] and delivery["tick_ns"] in grid and key not in deliveries, f"unique scheduled delivery {session}")
            deliveries[key] = delivery
        require(len(deliveries) == len(protocol["arms"]) * protocol["ticks"], f"complete recorded grid {session}")
        deliveries_count += len(deliveries)
        enrollments = [event for event in prediction["events"] if event["kind"] == "enroll"]
        require(len(enrollments) == protocol["stages"], f"public enrollment count {session}")
        require(len(reference["stages"]) == protocol["stages"], f"registered stage count {session}")
        for slot, stage in enumerate(reference["stages"]):
            require(stage["slot"] == slot, f"registered stage order {session}/{slot}")
            midpoint = (stage["sent_ns"] + stage["returned_ns"] + 1) // 2
            checkpoint = next((tick for tick in grid if midpoint <= tick < stage["returned_ns"]), None)
            require(checkpoint is not None, f"registered midpoint checkpoint {session}/{slot}")
            frozen = deliveries[(PRIMARY_ARM, checkpoint)]
            # Identity is derived only from public enrollment, before consulting
            # the private stage label used to qualify the offline checkpoint.
            known = [event for event in enrollments if event["available_ns"] <= checkpoint]
            require(bool(known), f"public enrollment available {session}/{slot}")
            enrollment = max(known, key=lambda event: event["available_ns"])
            require(enrollment["sid"] == prediction["sid"] and enrollment["parent_task"] == prediction["parent_task"], f"public identity {session}/{slot}")
            require(enrollment["child"] == frozen["child"], f"public delivered child identity {session}/{slot}")
            require(enrollment["child"] == stage["child"], f"retrospective stage-child correspondence {session}/{slot}")
            require(frozen["received_ns"] < stage["returned_ns"], f"recorded receipt before return {session}/{slot}")
            public_payload = {key: frozen[key] for key in PUBLIC_DELIVERY_FIELDS}
            decision = check_archived_link_delivery(
                public_payload, expected_child=enrollment["child"], max_delivery_age_ns=None,
            )
            require(decision["action"] == "a0" and decision["distribution"] is None, f"passive output {session}/{slot}")
            reasons.update(decision["reasons"])
            observed_sets[tuple(decision["phase_check"]["phases"] or [])] += 1
            canonical_payload = json.dumps(public_payload, sort_keys=True, separators=(",", ":")).encode()
            rows_out.append({
                "session": session, "slot": slot, "prediction_file": prediction_name,
                "reference_file": reference_name, "arm": PRIMARY_ARM,
                "checkpoint_ns": checkpoint, "source_sid": prediction["sid"],
                "source_epoch": prediction["epoch"], "source_scope": prediction["scope"],
                "source_clock_domain": prediction["clock_domain"],
                "public_expected_child": enrollment["child"],
                "public_delivery": public_payload, "public_payload_sha256": sha256(canonical_payload),
                "recorded_delivery_before_return": True,
                "adapter_decision": decision,
            })

    expected = protocol["sessions"] * protocol["stages"]
    require(len(rows_out) == expected, "all registered stage checkpoints retained")
    ages = [row["adapter_decision"]["delivery_age_ns"] for row in rows_out]
    require(all(type(age) is int and age >= 0 for age in ages), "defined recorded delivery ages")
    summary = {
        "schema": "article5.archived-phase-set-compatibility/1",
        "study_type": "offline compatibility audit of already saved Lab02 outputs",
        "adapter_version": ADAPTER_VERSION, "primary_arm": PRIMARY_ARM,
        "new_physical_experiments": 0, "phase_predictor_runs": 0, "active_mutations": 0,
        "source_pinned_commit": manifest["pinned_commit"],
        "source_trial_preregistration_commit": manifest["trial_preregistration_commit"],
        "source_manifest_sha256": sha256((source_dir / "manifest.json").read_bytes()),
        "source_protocol_sha256": sha256((source_dir / "protocol.json").read_bytes()),
        "source_registration_sha256": registration_hash,
        "analysis_program_sha256": sha256(Path(__file__).read_bytes()),
        "adapter_program_sha256": sha256((Path(__file__).parent / "adapters.py").read_bytes()),
        "manifest_files_checked": len(manifest["files"]),
        "original_raw_file_hashes_checked": len(original["sha256"]),
        "recorded_deliveries_in_verified_grids": deliveries_count,
        "registered_sessions": protocol["sessions"], "registered_stage_checkpoints": expected,
        "audited_stage_checkpoints": len(rows_out), "hold_count": len(rows_out),
        "q0_possible_count": sum("q0" in (row["adapter_decision"]["phase_check"]["phases"] or []) for row in rows_out),
        "unknown_phase_set_count": sum(row["adapter_decision"]["phase_check"]["phases"] is None for row in rows_out),
        "reason_counts": dict(sorted(reasons.items())),
        "observed_phase_sets": [{"phases": list(phases), "count": count} for phases, count in sorted(observed_sets.items())],
        "recorded_delivery_age_ns": {"min": min(ages), "median": statistics.median(ages), "max": max(ages)},
        "registered_source_snapshot_max_age_ns": protocol["max_age_ms"] * 1_000_000,
        "live_consumer_max_delivery_age_ns": None,
        "distributions_manufactured": 0,
        "limitations": [
            "All rows are previously recorded outputs; no source predictor is re-executed.",
            "Checkpoint selection uses archived call/return bounds and is retrospective; the adapter input contains no private purpose or reference phase.",
            "The source snapshot-age parameter is not a consumer delivery-age contract.",
            "Public child binding does not establish purpose, resource/configuration mapping or a live consumer contract.",
            "HOLD demonstrates refusal on these archived inputs; it is not evidence of intrusion prevention or phase-estimator accuracy.",
            "Hash consistency checks bind saved bytes; they do not establish original host integrity."
        ],
    }
    return summary, rows_out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_dir", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    summary, rows = audit(args.source_dir)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    rows_raw = "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows).encode()
    (args.output_dir / "archived_phase_rows.jsonl").write_bytes(rows_raw)
    summary["audit_rows_sha256"] = sha256(rows_raw)
    (args.output_dir / "archived_phase_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({key: summary[key] for key in (
        "study_type", "audited_stage_checkpoints", "hold_count", "q0_possible_count",
        "active_mutations", "distributions_manufactured", "reason_counts",
    )}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
