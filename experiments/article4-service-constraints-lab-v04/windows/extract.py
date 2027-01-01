"""Build the derived window table of article 4 from the raw evidence archives.

Evidence kind: recomputation of old logs.  No new measurement is made here.

Every window of series r01-r08 is read from the gzip records inside the zip
archives of the article-4 lab (branch article4-external-analysis-v0.2, commit
4a16641).  The four observed components are recomputed from the raw request
rows, CPU samples and readiness records and compared with the stored X.
Stored analysis tables (episodes.csv) of the lab are not used.

    python -B extract.py --lab <path to article4-service-constraints-lab-v04>
    python -B extract.py --lab <path> --check     # compare with data/windows.csv
"""
import argparse
import csv
import gzip
import hashlib
import io
import json
import math
import re
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
TABLE = HERE / "data" / "windows.csv"
SOURCES = HERE / "data" / "SOURCES.json"

# series -> (archive relative to the lab, prefix inside the archive, plan file, environment)
ARCHIVES = {
    "r01": ("evidence_20261213.zip", "data/", "plan.json", "local"),
    "r02": ("r02/evidence_r02_20261213.zip", "data/", "r02/plan.json", "local"),
    "r03": ("r03/evidence_r03_20261213.zip", "data/", "r03/plan.json", "local"),
    "r04": ("r04/evidence_r04_20261213.zip", "data/", "r04/plan.json", "local"),
    "r05": ("r05/evidence_r05_20261214.zip", "r05/data/", "r05/plan.json", "local"),
    "r06": ("r06/evidence_r06_20261214.zip", "r06/data/", "r06/plan.json", "local"),
    "r07": ("r07/evidence_r07_20261214.zip", "r07/data/", "r07/plan.json", "local"),
    # r08 repeats the r07 design on a GitHub-hosted CI runner
    "r08": ("r08/evidence.zip", "data/", "r07/plan.json", "ci"),
}
STAGES = ("pilot", "calibration", "qualification", "evaluation")
COLUMNS = (
    "series", "env", "cycle", "stage", "index", "seq", "id", "utc_completed", "policy", "load",
    "rate", "family", "dependency", "mode", "step", "block", "planned_action", "action",
    "prescribed_delay_s", "applied_delay_s", "spent_errors", "limits_profile",
    "X1", "X2", "X3", "X4", "R1", "R2", "R3", "R4", "U1", "U2", "U3", "U4",
    "b1", "b2", "b3", "b4", "ref1", "ref2", "ref3", "ref4",
    "planned_ops", "failed_ops", "failed_prefix_ops", "deadline_failed_ops",
)
PATTERN = re.compile(r"(?:cycle(\d\d)/)?(pilot|calibration|qualification|evaluation)/episode-(\d+)\.json\.gz$")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def percentile95(values):
    """Same order statistic as the lab runner: element ceil(0.95 n) of the sorted sample."""
    values = sorted(values)
    return values[math.ceil(.95 * len(values)) - 1] if values else None


def recompute(record, prefix_n):
    """Observed components from raw rows only (errors, p95 ms, CPU %, readiness s)."""
    rows = record["operations"]
    errors = sum(1 for r in rows if r["index"] >= prefix_n and not r["success"])
    p95 = percentile95([r["latency_ms"] for r in rows if r["success"]])
    samples = [s["bounded_pct"] for s in record["server"]["cpu_samples"]
               if s["start_ns"] >= record["start_ns"] and s["monotonic_ns"] <= record["window_end_ns"]]
    cpu = max(samples) if samples else None
    if record["action"] == "a0":
        ready = 0.0
    elif record["readiness"].get("success") and record["readiness"].get("ready_ns") is not None:
        ready = (record["readiness"]["ready_ns"] - record["mutation"]["mutation_start_ns"]) / 1e9
    else:
        ready = None
    return [errors, p95, cpu, ready]


def text(value):
    if value is None:
        return ""
    if isinstance(value, float):
        return repr(value)
    return str(value)


def rows_of(lab):
    for series, (archive, prefix, plan_file, env) in ARCHIVES.items():
        plan = json.loads((lab / plan_file).read_text(encoding="utf-8"))
        prefix_n = plan["prefix_operations"]
        with zipfile.ZipFile(lab / archive) as z:
            names = sorted(n for n in z.namelist() if n.startswith(prefix) and PATTERN.search(n))
            found = []
            for name in names:
                cycle, stage, index = PATTERN.search(name).groups()
                found.append((int(cycle or 0), STAGES.index(stage), int(index), name))
            for seq, (cycle, stage_no, index, name) in enumerate(sorted(found)):
                rec = json.loads(gzip.decompress(z.read(name)))
                spec = rec["spec"]
                ops = rec["operations"]
                X = rec["X"]
                R = recompute(rec, prefix_n)
                U = rec.get("forecast") or [None] * 4
                ref = rec.get("reference_forecast") or rec.get("retired_forecast") or [None] * 4
                dist = rec.get("disturbance") or {}
                row = dict(
                    series=series, env=env, cycle=cycle, stage=STAGES[stage_no], index=index, seq=seq,
                    id=rec["id"], utc_completed=rec.get("utc_completed"), policy=spec.get("policy"),
                    load=spec["load"], rate=plan["loads"][spec["load"]], family=spec.get("family"),
                    dependency=spec.get("dependency"), mode=spec.get("mode"),
                    step=spec.get("trajectory_step"), block=spec.get("block"),
                    planned_action=spec.get("action"), action=rec["action"],
                    prescribed_delay_s=spec.get("prescribed_delay_s", 0.0),
                    applied_delay_s=dist.get("applied_delay_s", 0.0),
                    spent_errors=rec.get("spent_errors"), limits_profile=spec.get("limits"),
                    planned_ops=rec.get("planned_operations", len(ops)),
                    failed_ops=sum(1 for r in ops if not r["success"]),
                    failed_prefix_ops=sum(1 for r in ops if r["index"] < prefix_n and not r["success"]),
                    deadline_failed_ops=sum(1 for r in ops if not r["success"] and r.get("status") in (None, 0)),
                )
                for j in range(4):
                    row[f"X{j+1}"] = X[j]
                    row[f"R{j+1}"] = R[j]
                    row[f"U{j+1}"] = U[j]
                    row[f"b{j+1}"] = rec["limits"][j]
                    row[f"ref{j+1}"] = ref[j]
                yield {k: text(row[k]) for k in COLUMNS}


def render(rows):
    out = io.StringIO()
    w = csv.DictWriter(out, COLUMNS, lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return out.getvalue()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lab", required=True, type=Path)
    ap.add_argument("--check", action="store_true", help="compare with the stored table, write nothing")
    args = ap.parse_args(argv)
    rows = list(rows_of(args.lab))
    body = render(rows)
    sources = {s: {"archive": a, "sha256": sha256(args.lab / a)} for s, (a, _, _, _) in ARCHIVES.items()}
    mismatch = sum(1 for r in rows for j in "1234" if r["X" + j] != r["R" + j])
    recorded = equal = 0
    for s, (archive, _, _, _) in ARCHIVES.items():
        manifest = (args.lab / archive).parent / "evidence_manifest.json"
        stated = (json.loads(manifest.read_text(encoding="utf-8")).get("archive") or {}).get("sha256")
        recorded += stated is not None
        equal += stated == sources[s]["sha256"]
    print(f"archive checksum equals the one in the lab manifest: {equal} of {recorded} "
          f"({len(ARCHIVES) - recorded} manifest(s) record no archive checksum)")
    print(f"windows: {len(rows)}; stored X differs from recomputed X in {mismatch} of {4*len(rows)} components")
    if args.check:
        same = TABLE.read_text(encoding="utf-8") == body
        same_src = json.loads(SOURCES.read_text(encoding="utf-8"))["archives"] == sources
        print("table identical:", same, "| archive checksums identical:", same_src)
        return 0 if same and same_src else 1
    TABLE.parent.mkdir(parents=True, exist_ok=True)
    TABLE.write_text(body, encoding="utf-8", newline="\n")
    SOURCES.write_text(json.dumps(dict(
        evidence_kind="recomputation of old logs",
        lab="experiments/article4-service-constraints-lab-v04 at commit 4a16641 (branch article4-external-analysis-v0.2)",
        archives=sources, windows=len(rows), table_sha256=hashlib.sha256(body.encode("utf-8")).hexdigest(),
        stored_vs_recomputed_component_mismatches=mismatch), indent=2, sort_keys=True) + "\n",
        encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
