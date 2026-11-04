"""Optional q2 evidence boundary, separate from attack-state probabilities.

Authentication outcomes, source names and model behavior predictions are not
proof of an initial-access attack. Counts below are diagnostics only. A future
schema1 keeps its negative-only behavior. Opt-in schema2 needs both a pinned
actual IAM collector snapshot and an independently pinned calibration artifact.
Hashes bind trusted operator inputs; they do not authenticate a hostile source,
collector, annotation process or calibration feature extractor.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import stat
import sys
from statistics import NormalDist
from types import MappingProxyType


POLICY_ID = "lab02-q2-support-v1-negative-boundary"
POSITIVE_POLICY_ID = "lab02-q2-support-v2-pinned-iam-calibration"
MODE = "require_attack_specific_support"
PATTERN_FIELDS = {"enabled", "calibrated", "parameter_basis", "lookback_s",
                  "min_unique_failed_attempts", "min_distinct_accounts", "min_failure_fraction"}
PARAMETER_FIELDS = PATTERN_FIELDS-{"enabled", "calibrated", "parameter_basis"}
IAM_SCHEMA = "lab02-corporate-iam-v1"
_LOAD_TOKEN = object()
_SHA = re.compile(r"[a-f0-9]{64}\Z")


def _sha(value):
    return isinstance(value, str) and bool(_SHA.fullmatch(value))


def _text(value):
    return isinstance(value, str) and 0 < len(value) <= 256 and value.strip().lower() not in {"", "unknown", "none", "null", "-"}


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def _fields(value, expected, name):
    if not isinstance(value, dict) or set(value) != expected:
        raise ValueError("invalid q2 support " + name + " fields")


def _number(value, name, *, positive=False):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("invalid q2 support " + name)
    try:
        value = float(value)
    except (ValueError, OverflowError):
        raise ValueError("invalid q2 support " + name) from None
    if not math.isfinite(value) or value < 0 or positive and value <= 0:
        raise ValueError("invalid q2 support " + name)
    return value


def validate_q2_support_profile(profile):
    """Return an optional validated policy without changing legacy profiles.

    schema1 intentionally refuses enabled/calibrated credential claims.
    schema2 enables only the enrolled IAM/calibration loader path. Neither
    version interprets a boolean as calibrated evidence; an authenticated
    target-exploitation finding format is still unavailable.
    """
    if not isinstance(profile, dict):
        raise ValueError("corporate profile must be an object")
    if "q2_support_contract" not in profile:
        return None
    value = profile["q2_support_contract"]
    version = value.get("schema_version") if isinstance(value, dict) else None
    keys = {"schema_version", "policy_id", "mode", "credential_pattern", "target_exploitation_evidence"}
    if version == 2:
        keys |= {"iam_evidence", "calibration_artifact_sha256"}
    _fields(value, keys, "contract")
    if type(version) is not int or version not in {1, 2}:
        raise ValueError("unsupported q2 support schema")
    if value["policy_id"] != (POLICY_ID if version == 1 else POSITIVE_POLICY_ID) or value["mode"] != MODE:
        raise ValueError("unsupported q2 support policy")
    pattern = value["credential_pattern"]
    _fields(pattern, PATTERN_FIELDS, "credential pattern")
    if type(pattern["enabled"]) is not bool or type(pattern["calibrated"]) is not bool:
        raise ValueError("q2 pattern enabled/calibrated must be booleans")
    if version == 1 and (pattern["enabled"] or pattern["calibrated"]):
        raise ValueError("q2 positive admission is not implemented in policy v1")
    if version == 2 and pattern["calibrated"]:
        raise ValueError("q2 calibration requires a pinned artifact, not a boolean")
    if pattern["parameter_basis"] != ("illustrative_not_fitted_or_validated" if version == 1 else "external_calibration_artifact_required"):
        raise ValueError("unsupported q2 credential parameter basis")
    _number(pattern["lookback_s"], "lookback_s", positive=True)
    for name, minimum in (("min_unique_failed_attempts", 2), ("min_distinct_accounts", 1)):
        if type(pattern[name]) is not int or pattern[name] < minimum:
            raise ValueError("invalid q2 support " + name)
    fraction = _number(pattern["min_failure_fraction"], "min_failure_fraction", positive=True)
    if fraction > 1:
        raise ValueError("q2 failure fraction must not exceed one")
    if pattern["min_distinct_accounts"] > pattern["min_unique_failed_attempts"]:
        raise ValueError("q2 distinct-account minimum exceeds failed-attempt minimum")
    _fields(value["target_exploitation_evidence"], {"status"}, "target evidence")
    if value["target_exploitation_evidence"]["status"] != "unavailable_no_enrolled_format":
        raise ValueError("q2 target evidence admission is not implemented in policy v1")
    if version == 2:
        enrolled = value["iam_evidence"]
        _fields(enrolled, {"source_schema_id", "sensor_id", "asset_id", "trusted_proxy",
                           "capture_source_sha256", "adapter_source_sha256"}, "IAM enrollment")
        if (enrolled["source_schema_id"] != IAM_SCHEMA or enrolled["sensor_id"] != "internal-api"
                or enrolled["asset_id"] != "INTERNAL" or enrolled["trusted_proxy"] != "10.10.10.10/32"
                or not all(_sha(enrolled[key]) for key in ("capture_source_sha256", "adapter_source_sha256"))):
            raise ValueError("unsupported q2 IAM enrollment")
        if value["calibration_artifact_sha256"] is not None and not _sha(value["calibration_artifact_sha256"]):
            raise ValueError("q2 calibration requires an explicit SHA256 pin")
    return value


def _auth_diagnostics(record, pattern):
    events = record.get("events", [])
    if not isinstance(events, list):
        raise ValueError("q2 diagnostic events must be a list")
    times = [_number(event["occurred_s"], "occurred_s") for event in events]
    anchor = max(times, default=0.0)
    lower = anchor - float(pattern["lookback_s"])
    unique, duplicates, conflicts = {}, 0, set()
    for event in events:
        if event.get("source") != "auth" or event.get("operation") != "auth_attempt":
            continue
        if float(event["occurred_s"]) < lower:
            continue
        identifier = event.get("event_id")
        if not isinstance(identifier, str) or not identifier or len(identifier) > 512:
            raise ValueError("q2 diagnostics require bounded stable auth event IDs")
        body = (event.get("result", "unknown"), event.get("object_id", "unknown"),
                float(event["occurred_s"]))
        if identifier in unique:
            duplicates += 1
            if unique[identifier] != body:
                conflicts.add(identifier)
            continue
        unique[identifier] = body
    # A conflicting stable ID supplies no usable outcome in the diagnostic.
    outcomes = [body for key, body in unique.items() if key not in conflicts]
    failures = [body for body in outcomes if body[0] in {"failure", "denied", "invalid"}]
    known_accounts = {body[1] for body in failures
                      if isinstance(body[1], str) and body[1] not in {"", "unknown"}}
    successes = sum(body[0] == "success" for body in outcomes)
    return {"scope": "current_normalized_window_only_not_rolling_history",
            "anchor_occurred_s": anchor, "lookback_s": pattern["lookback_s"],
            "unique_auth_attempts": len(outcomes), "failed_auth_attempts": len(failures),
            "successful_auth_attempts": successes, "distinct_failed_account_targets": len(known_accounts),
            "failure_fraction": len(failures) / len(outcomes) if outcomes else None,
            "duplicate_stable_auth_ids": duplicates, "conflicting_stable_auth_ids": len(conflicts),
            "credentials_or_account_values_returned": False,
            "counts_authorize_state": False}


def _pattern_match(diagnostics, parameters):
    return (diagnostics["failed_auth_attempts"] >= parameters["min_unique_failed_attempts"]
            and diagnostics["distinct_failed_account_targets"] >= parameters["min_distinct_accounts"]
            and diagnostics["failure_fraction"] is not None
            and diagnostics["failure_fraction"] >= parameters["min_failure_fraction"])


def assess_q2_support(record, candidate_state, profile, *, evidence=None, calibration=None, decision_time_s=None):
    """Only refuse an unsupported q2 candidate; never change model probabilities."""
    policy = validate_q2_support_profile(profile)
    if policy is None:
        return None
    implemented = policy["schema_version"] == 2
    base = {"policy_id": policy["policy_id"], "positive_admission_implemented": implemented}
    if candidate_state != 2:
        return {**base, "required": False, "applicable": True, "reasons": []}
    if implemented:
        return _assess_pinned_q2(record, policy, evidence, calibration, base, decision_time_s=decision_time_s)
    diagnostic = _auth_diagnostics(record, policy["credential_pattern"])
    diagnostic["pattern_match"] = _pattern_match(diagnostic, policy["credential_pattern"])
    return {**base, "required": True, "applicable": False,
            "reasons": ["missing_q2_attack_specific_support", "q2_credential_pattern_uncalibrated",
                        "q2_target_evidence_format_unavailable"],
            "credential_diagnostics": diagnostic,
            "interpretation": "v1 safety refusal only; counts, identity, source names and model labels cannot admit q2"}


class Q2IAMSnapshot:
    """Immutable actual-collector facts; attempted accounts never define actors."""
    def __init__(self, facts, enrollment_hash, manifest_hash, run_id, origin, *, _token=None):
        if _token is not _LOAD_TOKEN:
            raise ValueError("q2 IAM evidence requires the enrolled collector loader")
        self.facts = tuple(MappingProxyType(dict(fact)) for fact in facts)
        self.by_event = MappingProxyType({fact["event_id"]: fact for fact in self.facts})
        self.enrollment_hash, self.manifest_sha256 = enrollment_hash, manifest_hash
        self.source_run_id, self.run_start_epoch = run_id, origin


class Q2Calibration:
    """Compiled external artifact, without offline labels in runtime evidence."""
    def __init__(self, policy_hash, artifact_hash, parameters, summary, captures, runs, events, *, _token=None):
        if _token is not _LOAD_TOKEN:
            raise ValueError("q2 calibration requires the pinned artifact loader")
        self.policy_hash, self.artifact_sha256 = policy_hash, artifact_hash
        self.parameters, self.summary = MappingProxyType(parameters), MappingProxyType(summary)
        self.capture_hashes, self.run_ids, self.event_ids = frozenset(captures), frozenset(runs), frozenset(events)


def _source_adapter(enrolled):
    """Use the existing strict raw collector, not a permissive parallel parser.

    These two source helpers must accompany the loader on an offline host.
    No capture, SSH operation or subprocess is executed by this import.
    """
    folder = Path(__file__).resolve().parent / "deployment" / "corporate-services"
    modules = []
    for name, key in (("capture_observations", "capture_source_sha256"),
                      ("prepare_measured_windows", "adapter_source_sha256")):
        path = folder / (name+".py")
        if hashlib.sha256(path.read_bytes()).hexdigest() != enrolled[key]:
            raise ValueError("q2 enrolled collector source revision mismatch")
        spec = importlib.util.spec_from_file_location("_q2_"+name, path)
        module = importlib.util.module_from_spec(spec)
        previous = sys.modules.get("capture_observations")
        try:
            if modules:
                sys.modules["capture_observations"] = modules[0]
            spec.loader.exec_module(module)
        finally:
            if previous is None:
                sys.modules.pop("capture_observations", None)
            else:
                sys.modules["capture_observations"] = previous
        modules.append(module)
    return modules[1]


def load_q2_iam_snapshot(capture_root, expected_sha256, profile):
    """Load the current raw collector manifest with an independent operator pin.

    Existing load_capture verifies producer identity, source revision, files,
    transport host-key declarations and measured batch receipt. The operator
    must independently authenticate collector/transport; SHA is not a signature.
    Duplicate identical journal rows count once; conflicting request IDs refuse.
    """
    policy = validate_q2_support_profile(profile)
    if policy is None or policy["schema_version"] != 2:
        raise ValueError("q2 IAM loader requires schema2 enrollment")
    enrolled = policy["iam_evidence"]
    adapter = _source_adapter(enrolled)
    manifest, receipt, rows, _ = adapter.load_capture(Path(capture_root), expected_sha256)
    events = adapter.observed_events(rows)
    if not events:
        raise ValueError("q2 IAM snapshot contains no observed events")
    origin = min(event["occurred_epoch"] for event in events)
    received = receipt["used_target_epoch"]-origin
    for event in events:
        event.update(occurred_s=event["occurred_epoch"]-origin, received_s=received, run_start_epoch=origin)
    from enterprise_context import build_windows
    windows = build_windows(events, identity_enrichment={"bindings": rows["api-bindings.jsonl"]},
                            trusted_proxies=(enrolled["trusted_proxy"],))
    raw_by_request = {}
    for row in rows["iam-observations.jsonl"]:
        key = row["sensor_id"], row["request_id"]
        body = _digest(row)
        if key in raw_by_request and raw_by_request[key] != body:
            raise ValueError("q2 IAM conflicting stable request ID")
        raw_by_request[key] = body
    by_event = {}
    for window in windows:
        for event in window["events"]:
            if event["source"] != "auth" or event["operation"] != "auth_attempt":
                continue
            fact = {key: event[key] for key in ("event_id", "source", "operation", "result", "object_id",
                                               "session_id", "target", "occurred_s", "received_s")}
            fact.update(family_id=window["family_id"],
                        correlation_verified=window["correlation"]["entity_verified"] is True,
                        evidence_ref=expected_sha256+":"+event["event_id"])
            if fact["event_id"] in by_event and by_event[fact["event_id"]] != fact:
                raise ValueError("q2 IAM conflicting event projection")
            by_event[fact["event_id"]] = fact
    # Conservatively treat one producer boot/process instance as one run. It
    # cannot be reused across calibration/validation/evaluation by renaming files.
    producer = manifest["producer"]
    run_id = _digest({key: producer[key] for key in ("hostname", "boot_id", "pid", "process_start_ticks", "source_sha256")})
    return Q2IAMSnapshot(by_event.values(), _digest(enrolled), expected_sha256, run_id, origin, _token=_LOAD_TOKEN)


def _pinned_json(path, expected_sha256):
    if not _sha(expected_sha256):
        raise ValueError("q2 artifact requires an independent SHA256 pin")
    path = Path(path)
    info = path.lstat()
    if path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 4*1024*1024:
        raise ValueError("q2 artifact requires one bounded regular file")
    with path.open("rb") as stream:
        raw = stream.read(4*1024*1024+1)
    if len(raw) > 4*1024*1024:
        raise ValueError("q2 artifact exceeds its bounded size")
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("q2 calibration artifact checksum mismatch")
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate q2 artifact field")
            result[key] = value
        return result
    def nonfinite(_):
        raise ValueError("nonfinite q2 artifact number")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)


def _wilson(successes, total, confidence):
    if not total:
        return (0., 1.)
    z = NormalDist().inv_cdf((1+confidence)/2)
    p = successes/total
    denominator = 1+z*z/total
    centre = (p+z*z/(2*total))/denominator
    half = z*math.sqrt(p*(1-p)/total+z*z/(4*total*total))/denominator
    return max(0., centre-half), min(1., centre+half)


def load_q2_calibration(path, profile):
    """Compile an independently produced/pinned calibration artifact.

    Exact schema: {schema_version:1, kind:'q2_credential_pattern_calibration',
    source_schema_id, parameters:{lookback_s,min_unique_failed_attempts,
    min_distinct_accounts,min_failure_fraction}, acceptance:{confidence,
    required_precision_lcb,max_fpr_ucb,min_positive_validation_cases,
    min_negative_validation_cases}, cases:[{case_id,split,source_run_id,
    capture_manifest_sha256,event_ids,attack_truth,counts:{unique_auth_attempts,
    failed_auth_attempts,distinct_failed_account_targets}}]}.

    Split/run/capture/record disjointness and confusion/Wilson bounds are checked
    here. Labels and count extraction remain trusted OUTSIDE-evaluator inputs;
    their experimental independence/representativeness needs external review.
    Each independent case must have a distinct producer run ID. Passing this
    contract is scope-limited validation, never proof of production accuracy.
    """
    policy = validate_q2_support_profile(profile)
    if policy is None or policy["schema_version"] != 2:
        raise ValueError("q2 calibration requires schema2 enrollment")
    pin = policy["calibration_artifact_sha256"]
    artifact = _pinned_json(path, pin)
    _fields(artifact, {"schema_version", "kind", "source_schema_id", "parameters", "acceptance", "cases"}, "calibration artifact")
    if type(artifact["schema_version"]) is not int or artifact["schema_version"] != 1 or artifact["kind"] != "q2_credential_pattern_calibration" or artifact["source_schema_id"] != IAM_SCHEMA:
        raise ValueError("unsupported q2 calibration artifact")
    parameters = artifact["parameters"]
    _fields(parameters, PARAMETER_FIELDS, "calibration parameters")
    if parameters != {key: policy["credential_pattern"][key] for key in PARAMETER_FIELDS}:
        raise ValueError("q2 calibration parameters differ from enrolled diagnostic parameters")
    acceptance = artifact["acceptance"]
    _fields(acceptance, {"confidence", "required_precision_lcb", "max_fpr_ucb", "min_positive_validation_cases",
                         "min_negative_validation_cases"}, "calibration acceptance")
    for key in ("confidence", "required_precision_lcb", "max_fpr_ucb"):
        value = _number(acceptance[key], key)
        if value > 1 or key == "confidence" and value in (0, 1):
            raise ValueError("invalid q2 calibration probability")
    for key in ("min_positive_validation_cases", "min_negative_validation_cases"):
        if type(acceptance[key]) is not int or acceptance[key] < 1:
            raise ValueError("invalid q2 calibration case minimum")
    cases = artifact["cases"]
    if not isinstance(cases, list) or not 2 <= len(cases) <= 4096:
        raise ValueError("q2 calibration requires bounded calibration and validation cases")
    ids, runs, captures, events, splits = set(), set(), set(), set(), set()
    tp = fp = tn = fn = positives = negatives = 0
    for case in cases:
        _fields(case, {"case_id", "split", "source_run_id", "capture_manifest_sha256", "event_ids", "attack_truth", "counts"}, "calibration case")
        if (not _text(case["case_id"]) or case["case_id"] in ids or case["split"] not in {"calibration", "validation"}
                or not _sha(case["source_run_id"]) or case["source_run_id"] in runs
                or not _sha(case["capture_manifest_sha256"]) or case["capture_manifest_sha256"] in captures
                or type(case["attack_truth"]) is not bool):
            raise ValueError("q2 calibration cases require independent unique run/capture/label bindings")
        identifiers = case["event_ids"]
        if (not isinstance(identifiers, list) or not identifiers or len(identifiers) > 16384
                or any(not _text(identifier) for identifier in identifiers)
                or len(set(identifiers)) != len(identifiers) or events.intersection(identifiers)):
            raise ValueError("q2 calibration cases overlap stable observation IDs")
        counts = case["counts"]
        _fields(counts, {"unique_auth_attempts", "failed_auth_attempts", "distinct_failed_account_targets"}, "calibration counts")
        if any(type(value) is not int or value < 0 for value in counts.values()) or not (
                counts["distinct_failed_account_targets"] <= counts["failed_auth_attempts"] <= counts["unique_auth_attempts"]):
            raise ValueError("inconsistent q2 calibration counts")
        if len(identifiers) != counts["unique_auth_attempts"]:
            raise ValueError("q2 calibration counts do not match stable record inventory")
        diagnostic = {**counts, "failure_fraction": counts["failed_auth_attempts"]/counts["unique_auth_attempts"] if counts["unique_auth_attempts"] else None}
        match = _pattern_match(diagnostic, parameters)
        ids.add(case["case_id"]);runs.add(case["source_run_id"]);captures.add(case["capture_manifest_sha256"])
        events.update(identifiers);splits.add(case["split"])
        if case["split"] == "validation":
            truth = case["attack_truth"]
            positives += truth;negatives += not truth
            tp += truth and match;fn += truth and not match
            fp += not truth and match;tn += not truth and not match
    if splits != {"calibration", "validation"}:
        raise ValueError("q2 calibration requires a separate validation split")
    precision = _wilson(tp, tp+fp, acceptance["confidence"])
    fpr = _wilson(fp, fp+tn, acceptance["confidence"])
    accepted = (positives >= acceptance["min_positive_validation_cases"] and negatives >= acceptance["min_negative_validation_cases"]
                and precision[0] >= acceptance["required_precision_lcb"] and fpr[1] <= acceptance["max_fpr_ucb"])
    summary = {"accepted": accepted, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
               "positive_validation_cases": positives, "negative_validation_cases": negatives,
               "precision_wilson_lcb": precision[0], "fpr_wilson_ucb": fpr[1],
               "confidence": acceptance["confidence"], "scope": "independent externally annotated case summaries; deployment representativeness unverified"}
    return Q2Calibration(_digest(policy), pin, dict(parameters), summary, captures, runs, events, _token=_LOAD_TOKEN)


def _require_snapshot(policy, evidence):
    if not isinstance(evidence, Q2IAMSnapshot) or evidence.enrollment_hash != _digest(policy["iam_evidence"]):
        raise ValueError("q2_iam_admission_missing_or_mismatched_snapshot")


def _match_iam(event, record, evidence):
    fact = evidence.by_event.get(event.get("event_id"))
    if fact is None:
        raise ValueError("q2_iam_admission_unknown_event")
    keys = ("source", "operation", "result", "object_id", "session_id", "target")
    if any(event.get(key) != fact[key] for key in keys):
        raise ValueError("q2_iam_admission_event_mismatch")
    for key in ("occurred_s", "received_s"):
        value = _number(event.get(key), key)
        if abs(value-fact[key]) > 1e-6:
            raise ValueError("q2_iam_admission_time_mismatch")
    if record.get("clock_domain") != "run_relative" or record.get("family_id") != fact["family_id"]:
        raise ValueError("q2_iam_admission_entity_or_clock_mismatch")
    if "run_start_epoch" in record and record["run_start_epoch"] != evidence.run_start_epoch:
        raise ValueError("q2_iam_admission_run_origin_mismatch")
    width, index = record.get("window_seconds"), record.get("window_index")
    if (type(width) not in (int, float) or not math.isfinite(width) or width <= 0
            or type(index) is not int or index < 0
            or int(fact["received_s"] // width) != index
            or int(event["received_s"] // width) != index
            or record.get("window_start_s") != index*width
            or record.get("window_end_s") != (index+1)*width):
        raise ValueError("q2_iam_admission_receipt_bucket_mismatch")
    return fact


def admit_q2_iam_windows(records, profile, evidence):
    """Optional schema2 pre-vector admission; root runtime must call explicitly.

    auth_attempt stays OUTSIDE NATIVE_OPERATIONS. Schema1/legacy have no change.
    Repeated stable IDs in an evaluation batch refuse before features, even
    across windows. Identical raw-journal duplicates are deduplicated by the
    source loader; an evaluator batch cannot replay an admitted anchor.
    """
    policy = validate_q2_support_profile(profile)
    if policy is None or policy["schema_version"] != 2:
        return None
    seen, seen_windows = set(), set()
    for record in records:
        registered_window = False
        for event in record.get("events", []):
            known = isinstance(evidence, Q2IAMSnapshot) and event.get("event_id") in evidence.by_event
            if not known and (event.get("source") != "auth" or event.get("operation") != "auth_attempt"):
                continue
            _require_snapshot(policy, evidence)
            fact = _match_iam(event, record, evidence)
            if fact["event_id"] in seen:
                raise ValueError("q2_iam_admission_replayed_event")
            if not registered_window:
                key = record["family_id"], record["window_index"]
                if key in seen_windows:
                    raise ValueError("q2_iam_admission_replayed_window")
                seen_windows.add(key)
                registered_window = True
            seen.add(fact["event_id"])
    return {"policy_id": policy["policy_id"], "admitted_unique_iam_observations": len(seen),
            "capture_manifest_sha256": evidence.manifest_sha256 if isinstance(evidence, Q2IAMSnapshot) else None}


def _assess_pinned_q2(record, policy, evidence, calibration, base, *, decision_time_s=None):
    result = {**base, "required": True, "applicable": False, "reasons": [],
              "interpretation": "credential-pattern support for a model q2 proposal; no state assignment, actor identity or production accuracy claim"}
    reasons = result["reasons"]
    pattern = policy["credential_pattern"]
    diagnostics = _auth_diagnostics(record, pattern)
    diagnostics["pattern_match"] = _pattern_match(diagnostics, pattern)
    result["credential_diagnostics"] = diagnostics
    if not pattern["enabled"]:
        reasons.append("q2_credential_pattern_disabled")
    if evidence is None:
        reasons.append("missing_q2_enrolled_iam_snapshot")
    else:
        _require_snapshot(policy, evidence)
        current = [_match_iam(event, record, evidence) for event in record.get("events", [])
                   if event.get("event_id") in evidence.by_event or
                   event.get("source") == "auth" and event.get("operation") == "auth_attempt"]
        received_cutoff = max((_number(event.get("received_s"), "received_s") for event in record.get("events", [])), default=0.)
        cutoff = received_cutoff
        if decision_time_s is not None:
            cutoff = _number(decision_time_s, "decision_time_s")
            if record.get("clock_domain") != "run_relative" or cutoff < received_cutoff:
                raise ValueError("q2 decision time must follow receipts in the same explicit clock domain")
        anchors = [fact for fact in current if fact["result"] == "failure" and fact["correlation_verified"]
                   and 0 <= cutoff-fact["occurred_s"] <= pattern["lookback_s"]]
        if not anchors:
            reasons.append("missing_q2_current_verified_failed_attempt")
        # The raw collector assigns one measured batch receipt. Facts outside
        # this decision's receipt cutoff or issued entity can never contribute.
        facts = [fact for fact in evidence.facts if fact["family_id"] == record.get("family_id")
                 and fact["correlation_verified"] and fact["received_s"] <= received_cutoff
                 and 0 <= cutoff-fact["occurred_s"] <= pattern["lookback_s"]]
        failures = [fact for fact in facts if fact["result"] == "failure"]
        diagnostics = {"scope": "enrolled_raw_iam_snapshot_received_by_current_window_same_issued_entity",
                       "unique_auth_attempts": len(facts), "failed_auth_attempts": len(failures),
                       "distinct_failed_account_targets": len({fact["object_id"] for fact in failures}),
                       "failure_fraction": len(failures)/len(facts) if facts else None,
                       "credentials_or_account_values_returned": False, "counts_authorize_state": False}
        diagnostics["pattern_match"] = _pattern_match(diagnostics, pattern)
        result["credential_diagnostics"] = diagnostics
        if anchors and diagnostics["pattern_match"]:
            result["evidence_refs"] = [fact["evidence_ref"] for fact in failures]
            result["capture_manifest_sha256"] = evidence.manifest_sha256
    if not diagnostics["pattern_match"]:
        reasons.append("q2_credential_pattern_not_matched")
    if calibration is None:
        reasons.append("q2_credential_pattern_uncalibrated")
    else:
        if (not isinstance(calibration, Q2Calibration) or calibration.policy_hash != _digest(policy)
                or calibration.artifact_sha256 != policy["calibration_artifact_sha256"]):
            raise ValueError("q2 calibration does not match its enrolled operator artifact")
        result["calibration"] = {"artifact_sha256": calibration.artifact_sha256, **calibration.summary}
        if not calibration.summary["accepted"]:
            reasons.append("q2_calibration_acceptance_not_met")
        if isinstance(evidence, Q2IAMSnapshot) and (evidence.manifest_sha256 in calibration.capture_hashes
                or evidence.source_run_id in calibration.run_ids or calibration.event_ids.intersection(evidence.by_event)):
            reasons.append("q2_calibration_evaluation_overlap")
    result["applicable"] = not reasons
    return result
