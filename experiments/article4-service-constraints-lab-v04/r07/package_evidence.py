"""Package the completed r07 observations and their unchanged independent audit.

This utility is a post-measurement packaging step, not an experiment or a
change to the registered measurement/analysis programs.
"""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def main():
    registration = read(HERE / "registration.json")
    summary = read(HERE / "analysis_final/summary.json")
    if not (summary.get("audit_passed") is True
            and summary.get("assigned_lifecycle_fully_accounted") is True
            and summary.get("observed_windows", -1) + summary.get("unexecuted_conditional_windows", -1) == 255):
        raise ValueError("A completed, fully accounted assigned lifecycle is required")
    for name, expected in registration["source_sha256"].items():
        if sha(HERE / name) != expected:
            raise ValueError("Registered source changed: " + name)
    for name, key in (("plan.json", "plan_sha256"), ("PROTOCOL_RU.md", "protocol_sha256")):
        if sha(HERE / name) != registration[key]:
            raise ValueError("Registered input changed: " + name)
    if sha(ROOT / "r02/analyze.py") != registration["raw_analysis_sha256"]:
        raise ValueError("Registered raw analyzer changed")
    if sha(HERE / "run_registered_series.py") != registration["orchestration_sha256"]:
        raise ValueError("Registered orchestrator changed")
    raw_windows = 0
    stages = {}
    for key, counts in summary["stage_status"].items():
        folder = HERE / "data" / key
        manifest_path = folder / "run_manifest.json"
        if counts["observed"] == 0:
            if manifest_path.exists() or counts["status"] not in {"not_started_due_to_terminal_calibration", "not_started_due_to_terminal_parent_calibration"}:
                raise ValueError("Unstarted stage is not a recorded terminal consequence: " + key)
            stages[key] = dict(counts)
            continue
        manifest = read(manifest_path)
        report = read(HERE / "analysis_final" / key / "summary.json")
        raw = sorted(folder.glob("episode-*.json.gz"))
        if (counts["observed"] != counts["planned"]
                or manifest.get("run_status") != "completed"
                or manifest.get("completed_episodes") != len(raw)
                or len(raw) != counts["planned"]
                or not report["audit_passed"]
                or report["stage_manifest_sha256"] != sha(manifest_path)
                or report["episode_sha256"] != {p.name: sha(p) for p in raw}):
            raise ValueError("Stage does not match its completed audit: " + key)
        raw_windows += len(raw)
        stages[key] = {**counts, "started_utc": manifest["started_utc"],
                       "finished_utc": manifest["finished_utc"],
                       "manifest_sha256": sha(manifest_path)}
    if raw_windows != summary["observed_windows"]:
        raise ValueError("Unexpected physical window count")
    files = [ROOT / "r02/analyze.py"]
    names = ["plan.json", "PROTOCOL_RU.md", "registration.json",
             *registration["source_sha256"], "offline_checks.py", "offline_checks.json",
             "offline_audit_checks.py", "offline_audit_checks.json", "run_registered_series.py"]
    files += [HERE / name for name in names]
    for directory in ("data", "analysis_final", "logs"):
        files += [p for p in (HERE / directory).rglob("*") if p.is_file()]
    files = sorted(set(files))
    if any(p.is_symlink() for p in files):
        raise ValueError("Evidence must be regular files")
    archive_path = HERE / "evidence_r07_20261214.zip"
    metadata = {}
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED,
                         compresslevel=9, allowZip64=True) as archive:
        for path in files:
            name = path.relative_to(ROOT).as_posix()
            payload = path.read_bytes()
            item = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            item.compress_type = zipfile.ZIP_DEFLATED
            item.external_attr = 0o100644 << 16
            archive.writestr(item, payload, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
            metadata[name] = {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
    manifest = {
        "packaged_utc": datetime.now(timezone.utc).isoformat(),
        "purpose": "Exact completed r07 linked-version evidence; registered measurements and analysis unchanged",
        "source_registration_commit": registration["commit"],
        "source_registration_sha256": sha(HERE / "registration.json"),
        "windows": {"planned": 255, "observed": raw_windows,
                    **{stage: sum(v["observed"] for k, v in summary["stage_status"].items() if k == stage or k.endswith("/"+stage)) for stage in ("pilot", "calibration", "qualification", "evaluation")},
                    "unexecuted_conditional": summary["unexecuted_conditional_windows"],
                    "missing_in_executed_stages": 0, "additional": 0},
        "stage_status": stages,
        "archive": {"name": archive_path.name, "bytes": archive_path.stat().st_size,
                    "sha256": sha(archive_path)},
        "files": metadata,
    }
    (HERE / "evidence_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"files": len(metadata), **manifest["archive"], "windows": manifest["windows"]}))


if __name__ == "__main__":
    main()
