"""Package the completed observed r04 lifecycle, without inventing missing trials.

All original raw files and both provenance registrations are preserved. A cycle
is finished only after audited evaluation or an audited terminal calibration.
Planned-but-unstarted downstream windows are reported separately from observed
windows; they are not classified as lost measurements. This script is offline.
"""
from datetime import datetime, timezone
from pathlib import Path
import argparse
import io
import json
import zipfile

from restore_evidence import digest, safe_member

HERE = Path(__file__).resolve().parent


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def file_hash(path):
    return digest(Path(path).read_bytes())


def checked_report(root, cycle, stage):
    path = root/"analysis_final"/f"cycle{cycle:02d}"/stage/"summary.json"
    report = load(path)
    require(report.get("raw_audit_passed") is True and report.get("cycle") == cycle
            and report.get("stage") == stage, "Missing successful raw audit: "+str(path))
    require(report.get("registration_sha256") == file_hash(root/"registration.json"),
            "Lifecycle report belongs to a different registration")
    require(report.get("final_analysis_sha256") == file_hash(root/"analyze_calibration_outcomes.py"),
            "Final report belongs to a different outcome auditor")
    return path, report


def checked_stage(root, cycle, stage, planned, report=None):
    folder = root/"data"/(f"cycle{cycle:02d}" if cycle else "")/stage
    manifest_path = folder/"run_manifest.json"
    manifest = load(manifest_path)
    expected_names = {"run_manifest.json", *(f"episode-{i:03d}.json.gz" for i in range(planned))}
    require({p.name for p in folder.iterdir()} == expected_names, "Incomplete/extra stage files: "+str(folder))
    require(manifest.get("completed_episodes") == planned and manifest.get("finished_utc")
            and manifest.get("cycle") == cycle and manifest.get("stage") == stage,
            "Stage is not complete: "+str(folder))
    if report is not None:
        require(report.get("windows") == planned and report.get("stage_manifest_sha256") == file_hash(manifest_path),
                "Lifecycle report differs from stage manifest")
        expected_hashes = {p.name: file_hash(p) for p in sorted(folder.glob("episode-*.json.gz"))}
        require(report.get("episode_sha256") == expected_hashes, "Lifecycle report differs from raw records")
    return {"planned": planned, "observed": planned, "status": "completed",
            "manifest": manifest_path.relative_to(root).as_posix(),
            "manifest_sha256": file_hash(manifest_path),
            "started_utc": manifest["started_utc"], "finished_utc": manifest["finished_utc"]}


def collect(root):
    plan, registration = load(root/"plan.json"), load(root/"registration.json")
    supplement = load(root/"lifecycle_registration.json")
    for name, expected in registration["source_sha256"].items():
        require(file_hash(root/name) == expected, "Registered source changed: "+name)
    require(file_hash(root/"plan.json") == registration["plan_sha256"]
            and file_hash(root/"PROTOCOL_RU.md") == registration["protocol_sha256"],
            "Registered plan/protocol changed")
    require(file_hash(root/"analysis_lifecycle.py") == supplement["supplement_sha256"]
            and file_hash(root/"LIFECYCLE_CORRECTION_RU.md") == supplement["correction_sha256"],
            "Registered lifecycle supplement changed")
    final_summary = load(root/"analysis_final/summary.json")
    require(final_summary.get("raw_audit_passed") is True
            and final_summary.get("final_analysis_sha256") == file_hash(root/"analyze_calibration_outcomes.py"),
            "Final aggregate audit is absent or belongs to a different auditor")
    pilot = checked_stage(root, 0, "pilot", plan["stage_sizes"]["pilot"],
                          load(root/"analysis_final/pilot/summary.json"))
    cycles = {}
    for cycle in plan["cycles"]:
        _, calibration = checked_report(root, cycle, "calibration")
        terminal = calibration.get("terminal_calibration") is True
        stages = {"calibration": checked_stage(root, cycle, "calibration", plan["stage_sizes"]["calibration"], calibration)}
        if terminal:
            require(calibration.get("forecast_build_eligible") is False
                    and calibration.get("lifecycle_status") == "terminal_calibration_ineligible",
                    "Terminal report has inconsistent forecast status")
            current = root/"data"/f"cycle{cycle:02d}"
            for forbidden in ("forecasts.json", "qualification.json", "qualification", "evaluation"):
                require(not (current/forbidden).exists(), "Terminal cycle has forbidden later output: "+forbidden)
            stages["calibration"]["status"] = "completed_terminal_forecast_ineligible"
            for stage in ("qualification", "evaluation"):
                stages[stage] = {"planned": plan["stage_sizes"][stage], "observed": 0,
                                 "status": "not_started_due_to_terminal_calibration"}
            status, reason = "terminal_calibration_ineligible", calibration["forecast_build_refusal"]
        else:
            require(calibration.get("forecast_build_eligible") is True, "Calibration has no final eligible/terminal state")
            for stage in ("qualification", "evaluation"):
                _, report = checked_report(root, cycle, stage)
                stages[stage] = checked_stage(root, cycle, stage, plan["stage_sizes"][stage], report)
            require(report.get("lifecycle_status") == "completed_evaluation", "Cycle is not yet complete")
            status, reason = "completed_evaluation", None
        cycles[f"cycle{cycle:02d}"] = {"status": status, "forecast_build_refusal": reason, "stages": stages}
    planned = pilot["planned"] + sum(s["planned"] for c in cycles.values() for s in c["stages"].values())
    observed = pilot["observed"] + sum(s["observed"] for c in cycles.values() for s in c["stages"].values())
    require(planned == 255, "Registered full design differs from 255 planned windows")
    require(final_summary.get("planned_windows") == planned and final_summary.get("observed_windows") == observed
            and final_summary.get("unexecuted_due_to_terminal_calibration") == planned-observed,
            "Final aggregate and raw lifecycle counts differ")
    for failure in final_summary["earlier_failures_preserved"]:
        require(file_hash(root/failure["path"]) == failure["sha256"], "A preserved prior refusal changed")
    raw_files = [p for p in (root/"data").rglob("*") if p.is_file()]
    require(sum(p.name.startswith("episode-") and p.name.endswith(".json.gz") for p in raw_files) == observed,
            "Raw episode count differs from completed/terminal lifecycle accounting")
    names = {p.relative_to(root).as_posix() for p in raw_files}
    names.update(("plan.json", "PROTOCOL_RU.md", "registration.json", "lifecycle_registration.json",
                  "LIFECYCLE_CORRECTION_RU.md", "analysis/cycle01/calibration/audit_failure.json",
                  "analysis/cycle01/calibration/summary.json", "analysis/pilot/summary.json",
                  "analysis_lifecycle/cycle02/calibration/audit_failure.json",
                  "FINAL_ANALYSIS_CORRECTION_RU.md", "analyze_calibration_outcomes.py"))
    for report_root in ("analysis_lifecycle", "analysis_final"):
        for path in (root/report_root).rglob("*"):
            if path.is_file() and path.suffix in (".json", ".csv") and path.name != "episodes.json":
                names.add(path.relative_to(root).as_posix())
    payloads, metadata = {}, {}
    for name in sorted(names):
        safe_member(name)
        path = root/name
        require(path.is_file() and not path.is_symlink(), "Missing/unsafe evidence file: "+name)
        data = path.read_bytes()
        payloads[name] = data
        metadata[name] = {"bytes": len(data), "sha256": digest(data)}
    counts = {"planned": planned, "observed": observed, "not_started_due_to_terminal_calibration": planned-observed,
              "missing_records_in_started_stages": 0,
              "interpretation": "Planned downstream stages after a registered terminal condition were not started; they are not lost observations."}
    return plan, registration, supplement, pilot, cycles, counts, payloads, metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=HERE)
    parser.add_argument("--archive-name", default="evidence_r04_20261213.zip")
    args = parser.parse_args()
    require(Path(args.archive_name).name == args.archive_name and args.archive_name.endswith(".zip"), "Invalid archive name")
    root = args.root.resolve()
    plan, registration, supplement, pilot, cycles, counts, payloads, metadata = collect(root)
    archive_path, manifest_path = root/args.archive_name, root/"evidence_manifest.json"
    if archive_path.exists() or manifest_path.exists():
        require(archive_path.is_file() and manifest_path.is_file(), "Partial previous package exists; refusing overwrite")
        previous = load(manifest_path)
        require(previous["files"] == metadata and previous["windows"] == counts and previous["cycles"] == cycles,
                "Existing package describes different evidence; refusing overwrite")
        require(previous["archive"]["name"] == args.archive_name
                and previous["archive"]["bytes"] == archive_path.stat().st_size
                and previous["archive"]["sha256"] == file_hash(archive_path), "Existing archive differs from manifest")
        print(json.dumps({"status": "already_verified", "archive": str(archive_path), "files": len(metadata), **counts}))
        return
    stream = io.BytesIO()
    date = datetime.fromisoformat(plan["created_utc"])
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in payloads.items():
            info = zipfile.ZipInfo(name, date_time=(date.year,date.month,date.day,0,0,0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    archive_bytes = stream.getvalue()
    manifest = {"created_utc": datetime.now(timezone.utc).isoformat(),
                "status": "complete_observed_evidence_with_explicit_terminal_paths",
                "source_commit": registration["commit"], "lifecycle_correction_commit": supplement["commit"],
                "final_analysis_sha256": file_hash(root/"analyze_calibration_outcomes.py"),
                "final_analysis_is_post_outcome_accounting_correction": True,
                "windows": counts, "pilot": pilot, "cycles": cycles,
                "archive": {"name": args.archive_name, "bytes": len(archive_bytes), "sha256": digest(archive_bytes)},
                "files": metadata}
    with archive_path.open("xb") as handle:
        handle.write(archive_bytes)
    with manifest_path.open("x", encoding="utf-8") as handle:
        json.dump(manifest, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    print(json.dumps({"status": "packaged", "archive": str(archive_path), "files": len(metadata),
                      "archive_bytes": len(archive_bytes), "archive_sha256": digest(archive_bytes), **counts}, ensure_ascii=False))


if __name__ == "__main__":
    main()
