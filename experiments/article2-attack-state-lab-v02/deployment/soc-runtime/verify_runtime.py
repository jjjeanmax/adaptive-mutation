"""Deployment-only load and missing-evidence safety check; no accuracy metric."""
import hashlib
import copy
import importlib.metadata
import json
import platform
from pathlib import Path

from evaluator_runtime import evaluate_windows, load_bundle

EXPECTED_MODEL_SHA256 = "a22e7400497ee8bff7ba4b5c634ea5fd7cacdb06dea8dcc28f0d7d2297a3a2f5"
ROOT = Path(__file__).resolve().parent


def main():
    model = ROOT / "models/models.joblib"
    digest = hashlib.sha256(model.read_bytes()).hexdigest()
    if digest != EXPECTED_MODEL_SHA256:
        raise ValueError("Only the explicitly selected frozen r07 candidate is allowed")
    bundle = load_bundle(model)
    profile = json.loads((ROOT / "config/enterprise_profile_r07.json").read_text())
    fixture = [{"family_id": "deployment-empty-evidence-check", "window_index": 0,
                "clock_domain": "run_relative", "window_start_s": 0,
                "window_end_s": 1, "window_seconds": 1, "events": [],
                "correlation": {"entity_verified": False, "identity_verified": False,
                                "ambiguous": True}}]
    checks = {}
    for tier in ("P1", "P2", "P3"):
        result = evaluate_windows(copy.deepcopy(fixture), bundle, enterprise_profile=profile, variant=tier)
        row = result["results"][0]
        if row["predicted_state"] is not None or row["attack_detected"] or row["decision"] != "abstain":
            raise AssertionError("Missing evidence must abstain for "+tier+", never become q0 or a confirmed alert")
        checks[tier] = {"decision": row["decision"], "q": row["predicted_state"],
                        "confirmed_alert": row["attack_detected"]}
    print(json.dumps({
        "status": "deployment_verification_passed", "model_sha256": digest,
        "python": platform.python_version(), "platform": platform.platform(),
        "packages": {name: importlib.metadata.version(name) for name in
                     ("numpy", "scipy", "scikit-learn", "joblib", "threadpoolctl", "cloudpickle")},
        "loaded_state_tiers": sorted(bundle["state_models"]),
        "p3_feature_count": len(bundle["feature_sets"]["P3"]),
        "verification_fixture": "empty evidence; deployment safety check only",
        "fixture_decision": row["decision"], "fixture_state": row["predicted_state"],
        "fixture_confirmed_alert": row["attack_detected"],
        "variant_missing_evidence": checks,
        "enterprise_observations_processed": 0, "accuracy_measured": False,
        "training_or_threshold_changes": False, "public_listener_started": False,
        "limitation": "Frozen synthetic-trained candidate; enterprise transferability is unvalidated."
    }, indent=2))


if __name__ == "__main__":
    main()
