"""Post-collection numerical audit of saved pre-action P0-matched estimates.

This audit constructs the causal input directly from raw public telemetry and
loads only the digest-verified unchanged vendor method. It does not call the
r03 controller or FrozenShadow. Numerical equality is not transfer accuracy.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("series", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    protocol = json.loads((args.series/"protocol.json").read_text())
    method_path = root/"vendor/lab02_method.py"
    model_path = root/"vendor/frozen_models.json"
    assert digest(method_path) == protocol["method_sha256"]
    assert digest(model_path) == protocol["model_sha256"]
    spec = importlib.util.spec_from_file_location("r03_independent_frozen_audit", method_path)
    method = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = method
    spec.loader.exec_module(method)
    model = json.loads(model_path.read_text())
    settings = method.Settings(**model["P1-reaction_settings"])
    issues, records, max_error = [], [], 0.0
    arrays = ("scores", "p_obs", "prior", "b")
    scalars = ("window", "end_s", "d", "lambda", "context_matrix", "weight_rule",
               "observation_prediction", "fusion_prediction", "prediction",
               "confirmed_change", "candidate", "candidate_count", "last_supported_s")
    for file in sorted((args.series/"runs").glob("*.json")):
        r = json.loads(file.read_text())
        cutoff = r["controller_decision"]["observation_cutoff_s"]
        public = r["decision_observation"]
        events = [dict(e) for e in public["events"] if e["source"] == "http" and e["received_s"] < cutoff]
        mutations = [dict(m) for m in public.get("mutations", [])
                     if m["action"] == "aE" and m["confirmed"] is True
                     and m["received_s"] < cutoff and m["completed_s"] < cutoff]
        feed = {"events": events, "mutations": mutations, "end_s": cutoff, "observation_end_s": cutoff}
        rows = method.windows(feed, .2, 4.0, missing=("auth", "flow"))
        engine = method.Estimator(method.load_observation(model["base"]), model["A0_global"],
                                  model["A0_global"], model["b0"], settings, "P0")
        outputs = [engine.step(row) for row in rows]
        saved = [x for x in r["frozen_shadow_before_action"]["estimates"] if x["variant"] == "P0-matched"]
        if rows != r["frozen_shadow_before_action"]["rows"]:
            issues.append([file.name, "feature_rows_mismatch"])
        if len(outputs) != len(saved):
            issues.append([file.name, "estimate_count_mismatch"])
        for recomputed, original in zip(outputs, saved):
            for key in scalars:
                if recomputed[key] != original[key]:
                    issues.append([file.name, recomputed["window"], key])
            for key in arrays:
                error = max(abs(a-b) for a, b in zip(recomputed[key], original[key]))
                max_error = max(max_error, error)
                if len(recomputed[key]) != len(original[key]) or error > 1e-12:
                    issues.append([file.name, recomputed["window"], key, error])
        if saved and saved[-1] != r["frozen_primary_estimate_before_action"]:
            issues.append([file.name, "controller_input_not_latest_computed_estimate"])
        records.append({"run_id": file.stem, "raw_sha256": digest(file),
                        "feature_windows": len(rows), "primary_estimates": len(saved),
                        "latest_prediction": None if not outputs else outputs[-1]["prediction"]})
    report = {"scope": "postcollection_independent_preaction_frozen_numeric_replay",
              "experimental": True, "transfer_accuracy_validated": False,
              "model_sha256": digest(model_path), "method_sha256": digest(method_path),
              "audit_source_sha256": digest(__file__), "series": str(args.series),
              "raw_runs": len(records), "primary_estimates": sum(x["primary_estimates"] for x in records),
              "maximum_array_error": max_error, "issues": issues, "runs": records,
              "not_checked": ["classifier accuracy", "class semantics in the new domain",
                              "online inference runtime equivalence", "defensive superiority"],
              "source_status": "audit script written after collection; acquisition sources unchanged"}
    with args.output.open("x", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    print(json.dumps({k: report[k] for k in ("raw_runs", "primary_estimates", "maximum_array_error", "issues")}))
    if issues:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
