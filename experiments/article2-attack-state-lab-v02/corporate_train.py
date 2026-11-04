"""State-only P1/P2/P3 training from pinned measured observations and separate GT.

No traffic, scenario generation, synthetic augmentation or runtime deployment.
Fit never opens test observations or test annotations. Trusted operator pins
establish input custody, not the truth or independence of a human annotation.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import copy
import hashlib
import importlib.util
from importlib.metadata import version
import json
import math
import os
from pathlib import Path
import re
import stat
import sys

import joblib
import numpy as np

from anomaly_model import RobustAnomalyModel
from r07_features import (P1, P2, P3, vectorize_records, CORPORATE_FEATURE_SCHEMA_ID,
                          CORPORATE_FEATURE_SETS, CORPORATE_P2_BASE)
from r07_models import X, fit_state, causal_filter, choose_threshold, evaluate, evaluate_decisions
from telemetry_adapter import normalize_events
from uncertainty import calibrate_uncertainty, observed_source_mask, window_decision

BEHAVIOR_UNAVAILABLE = "unavailable_unlabeled_corporate_cohort"
FEATURES = CORPORATE_FEATURE_SETS
PARTITIONS = {"train", "validation", "test"}
GROUPS = {"capture", "session", "identity", "campaign"}
OBSERVATION_KINDS = {"measured_polling_first_receipts_not_continuous_sensor_delivery"}
NATIVE_KIND = "measured_native_snapshot_first_receipts_not_continuous_sensor_delivery"
AUTHORIZATION_KINDS = {
    "measured_api_authorization_snapshot_first_receipts_v2": "corporate-services-v2",
    "measured_native_authorization_snapshot_first_receipts_v2": "native-state-sensor-v2"}
PAYLOAD_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,159}(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,159}){0,5}")
POLLING_OBSERVATIONS = {("http", "http_request"), ("auth", "auth_attempt")}
FORBIDDEN = {"scenario", "state_label", "attack_binary", "behavior_label", "behavior_labels",
             "attack_id", "attack_ids", "ground_truth", "q_true", "truth", "campaign", "campaign_id"}
WINDOW_FIELDS = {"family_id", "window_index", "events", "clock_domain", "window_seconds",
                 "window_start_s", "window_end_s", "run_start_epoch", "correlation",
                 "normalization_counts", "available_sources", "native_observations"}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def strict_json(raw):
    def members(pairs):
        value = {}
        for key, item in pairs:
            if key in value:raise ValueError("duplicate JSON member")
            value[key] = item
        return value
    def invalid(_):raise ValueError("nonfinite JSON")
    return json.loads(raw, object_pairs_hook=members, parse_constant=invalid)


def _fields(value, fields, name):
    if not isinstance(value, dict) or set(value) != set(fields):raise ValueError("invalid " + name + " fields")


def _text(value):
    return isinstance(value, str) and 0 < len(value) <= 512 and value.strip() == value and value.lower() not in {"unknown", "none", "null", ""}


def _digest(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _canonical(path, *, directory=False):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:raise ValueError("canonical absolute path required")
    for item in (path, *path.parents):
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("reparse/symlink input refused")
        if (item / ".git").exists() or (item / ".git").is_file():raise ValueError("private data/output must remain outside Git")
    info = path.stat()
    if directory:
        if not stat.S_ISDIR(info.st_mode):raise ValueError("directory required")
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("single-link regular input required")
    return path


def _read(path, expected, maximum=64 * 1024 * 1024):
    if not _digest(expected):raise ValueError("explicit raw-byte SHA256 pin required")
    path = _canonical(path)
    if not 0 < path.stat().st_size <= maximum:raise ValueError("bounded nonempty input required")
    raw = path.read_bytes()
    if len(raw) > maximum or sha(raw) != expected:raise ValueError("input checksum mismatch")
    return raw


def _tokens(entry):
    tokens = {(kind, name) for kind, names in entry["groups"].items() for name in names}
    tokens.add(("prepared_manifest", entry["prepared_manifest_sha256"]))
    tokens.add(("windows", entry["windows_sha256"]))
    return tokens


def audit_groups(entries):
    """Union all capture/session/identity/campaign links, before reading data."""
    parents = list(range(len(entries)))
    def find(i):
        while parents[i] != i:
            parents[i] = parents[parents[i]];i = parents[i]
        return i
    owner = {}
    for index, entry in enumerate(entries):
        for token in _tokens(entry):
            if token in owner:parents[find(index)] = find(owner[token])
            else:owner[token] = index
    components = defaultdict(set)
    for index, entry in enumerate(entries):components[find(index)].add(entry["partition"])
    if any(len(parts) > 1 for parts in components.values()):raise ValueError("capture/session/identity/campaign split leakage")
    return {part: len({find(i) for i, e in enumerate(entries) if e["partition"] == part}) for part in PARTITIONS}


def load_index(path, expected):
    value = strict_json(_read(path, expected, 1024 * 1024))
    _fields(value, {"schema_version", "kind", "annotation_authority", "state_definitions", "decision_policy", "entries"}, "cohort")
    if (type(value["schema_version"]) is not int or value["schema_version"] != 1 or
            value["kind"] != "measured_corporate_state_cohort" or value["state_definitions"] != "lab02-q0-q5-v09" or
            value["annotation_authority"] != "independent_operator_and_protected_audit"):
        raise ValueError("unsupported measured cohort/annotation contract")
    policy = value["decision_policy"]
    _fields(policy, {"max_validation_fpr", "max_selective_risk", "min_coverage", "min_sources"}, "decision policy")
    for key in ("max_validation_fpr", "max_selective_risk", "min_coverage"):
        item = policy[key]
        if type(item) not in (int, float) or not math.isfinite(item) or not (0 < item <= 1 if key == "min_coverage" else 0 <= item < 1):
            raise ValueError("invalid predeclared validation policy")
    if type(policy["min_sources"]) is not int or not 1 <= policy["min_sources"] <= 9:raise ValueError("invalid source count")
    entries = value["entries"]
    if not isinstance(entries, list) or not 3 <= len(entries) <= 256:raise ValueError("bounded three-part cohort required")
    ids = set()
    for entry in entries:
        base = {"capture_id", "partition", "prepared_manifest", "prepared_manifest_sha256", "windows", "windows_sha256", "labels", "labels_sha256", "groups"}
        if not isinstance(entry, dict) or not base <= set(entry) or set(entry)-base-{"payload_artifacts"}:raise ValueError("invalid cohort entry fields")
        if not _text(entry["capture_id"]) or entry["capture_id"] in ids or entry["partition"] not in PARTITIONS:raise ValueError("unique capture IDs and explicit partitions required")
        ids.add(entry["capture_id"])
        _fields(entry["groups"], GROUPS, "leakage groups")
        for names in entry["groups"].values():
            if not isinstance(names, list) or not 0 < len(names) <= 4096 or not all(_text(x) for x in names) or len(names) != len(set(names)):
                raise ValueError("explicit independent capture/session/identity/campaign groups required")
        for name in ("prepared_manifest", "windows", "labels"):
            # Metadata validation only. In particular do not stat/open test paths.
            if not isinstance(entry[name], str) or not Path(entry[name]).is_absolute() or not _digest(entry[name + "_sha256"]):raise ValueError("absolute pinned cohort paths required")
        if len({entry[name] for name in ("prepared_manifest", "windows", "labels")}) != 3:raise ValueError("observations and labels must be separate")
        if "payload_artifacts" in entry:
            payload = entry["payload_artifacts"]
            if (not isinstance(payload, dict) or not 4 <= len(payload) <= 256 or
                    not {"profile.json", "windows.jsonl"} <= set(payload) or "manifest.json" in payload or
                    any(not isinstance(name, str) or len(name)>255 or PAYLOAD_NAME.fullmatch(name) is None or not _digest(pin) for name, pin in payload.items()) or
                    payload.get("windows.jsonl") != entry["windows_sha256"]):raise ValueError("complete independently reserved native payload inventory required")
    if {entry["partition"] for entry in entries} != PARTITIONS:raise ValueError("train/validation/test reservations required")
    value["_group_components"] = audit_groups(entries)
    return value


def _no_truth(value):
    if isinstance(value, dict):
        if FORBIDDEN.intersection(value):raise ValueError("ground truth/campaign fields in observations")
        for child in value.values():_no_truth(child)
    elif isinstance(value, list):
        for child in value:_no_truth(child)


def _key(row):return (row["family_id"], row["window_index"])


def _native_preparer():
    path = Path(__file__).parent/"deployment/native-state-sensor/prepare_windows.py"
    spec = importlib.util.spec_from_file_location("corporate_native_prepared", path)
    module = importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def _authorization_preparer(kind):
    if kind not in AUTHORIZATION_KINDS:raise ValueError("unknown authorization preparation kind")
    directory = Path(__file__).parent/"deployment"/AUTHORIZATION_KINDS[kind]
    path = directory/"prepare_windows.py"
    spec = importlib.util.spec_from_file_location("corporate_"+AUTHORIZATION_KINDS[kind].replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(directory))
    try:spec.loader.exec_module(module)
    finally:sys.path.remove(str(directory))
    return module


def load_authorized_observations(entry):
    """Rebuild source context and native proofs, rather than opening JSONL alone."""
    manifest = strict_json(_read(entry["prepared_manifest"], entry["prepared_manifest_sha256"], 8*1024*1024))
    if manifest.get("kind") not in AUTHORIZATION_KINDS or "payload_artifacts" not in entry:
        raise ValueError("independently reserved complete V2 source payload required")
    return _authorization_preparer(manifest["kind"]).load_prepared(Path(entry["prepared_manifest"]).parent,
        entry["prepared_manifest_sha256"], expected_inventory=entry["payload_artifacts"],
        expected_windows_sha256=entry["windows_sha256"])


def load_observations(entry):
    manifest = strict_json(_read(entry["prepared_manifest"], entry["prepared_manifest_sha256"], 8 * 1024 * 1024))
    native = isinstance(manifest, dict) and manifest.get("kind") == NATIVE_KIND
    authorized = isinstance(manifest, dict) and manifest.get("kind") in AUTHORIZATION_KINDS
    expected_schema = 2 if authorized else 1
    if (not isinstance(manifest, dict) or type(manifest.get("schema_version")) is not int or manifest.get("schema_version") != expected_schema or manifest.get("kind") not in OBSERVATION_KINDS | {NATIVE_KIND} | AUTHORIZATION_KINDS.keys() or
            manifest.get("ground_truth_used") is not False or manifest.get("model_fitted") is not False or
            manifest.get("first_receipt_preserved") is not True or manifest.get("future_identity_enrichment_used") is not False or
            manifest.get("files_sha256", {}).get("windows.jsonl") != entry["windows_sha256"]):
        raise ValueError("first-receipt measured manifest required; legacy batch is not training data")
    if authorized:
        rows, _, _, manifest, _ = load_authorized_observations(entry)
        native = manifest["kind"] == "measured_native_authorization_snapshot_first_receipts_v2"
    elif native:
        if "payload_artifacts" not in entry:raise ValueError("native input requires independently reserved complete payload artifacts")
        rows, _, _, manifest = _native_preparer().load_prepared(Path(entry["prepared_manifest"]).parent,
            entry["prepared_manifest_sha256"], expected_inventory=entry["payload_artifacts"], expected_windows_sha256=entry["windows_sha256"])
    elif "payload_artifacts" in entry:raise ValueError("native payload inventory cannot relabel an HTTP polling kind")
    captures = manifest.get("captures")
    if not isinstance(captures, list) or not captures or any(not isinstance(x, dict) or not _digest(x.get("manifest_sha256")) for x in captures):
        raise ValueError("measured capture custody required")
    if not {x["manifest_sha256"] for x in captures}.issubset(set(entry["groups"]["capture"])):
        raise ValueError("index omitted an underlying capture group")
    if Path(entry["windows"]).parent != Path(entry["prepared_manifest"]).parent or Path(entry["windows"]).name != "windows.jsonl":
        raise ValueError("windows must be the pinned prepared sibling")
    origin, width = manifest.get("run_start_epoch"), manifest.get("window_seconds")
    if any(type(v) not in (int, float) or not math.isfinite(v) or v < 0 for v in (origin, width)) or width <= 0:
        raise ValueError("explicit finite measured origin/window duration required")
    if not native and not authorized:
        raw = _read(entry["windows"], entry["windows_sha256"])
        rows = [strict_json(line) for line in raw.splitlines() if line.strip()]
    if not rows or len(rows) > 200000 or manifest.get("window_count") != len(rows):raise ValueError("measured window count mismatch")
    keys, events, families = set(), set(), set()
    for row in rows:
        _no_truth(row)
        if not isinstance(row, dict) or set(row) - WINDOW_FIELDS or not _text(row.get("family_id")) or type(row.get("window_index")) is not int or row["window_index"] < 0:
            raise ValueError("unsupported clean runtime window")
        if row.get("clock_domain") != "run_relative" or not isinstance(row.get("events"), list) or not row["events"]:raise ValueError("observed events and clock required")
        if row.get("native_observations") and not native:
            raise ValueError("HTTP/IAM polling kind cannot enroll native observations")
        if any(type(row.get(k)) not in (int, float) or not math.isfinite(row[k]) for k in ("window_seconds", "window_start_s", "window_end_s")):
            raise ValueError("finite numeric window bounds required")
        if (row.get("window_seconds") != width or row.get("window_start_s") != row["window_index"] * width or
                row.get("window_end_s") != (row["window_index"] + 1) * width or row.get("run_start_epoch", origin) != origin):
            raise ValueError("window clock/bounds differ from measured manifest")
        row["run_start_epoch"] = origin
        if _key(row) in keys:raise ValueError("duplicate entity/window")
        keys.add(_key(row));families.add(row["family_id"])
        normalized = normalize_events(row["events"])
        if normalized["counts"]["rejected"] or len(normalized["events"]) != len(row["events"]):raise ValueError("training does not silently discard malformed observations")
        for event in row["events"]:
            if not native and (event.get("source"), event.get("operation")) not in POLLING_OBSERVATIONS:
                raise ValueError("HTTP/IAM polling kind cannot claim native/multisource observations")
            identifier = event.get("event_id")
            if not _text(identifier) or identifier in events:raise ValueError("duplicate/missing stable observed event")
            for field in ("occurred_s", "received_s"):
                if type(event.get(field)) not in (int, float) or not math.isfinite(event[field]):raise ValueError("finite observed time required")
            if int(event["received_s"] // width) != row["window_index"]:raise ValueError("event not in its first-receipt window")
            events.add(identifier)
        row["events"] = normalized["events"]
    if manifest.get("event_count") != len(events):raise ValueError("measured event count mismatch")
    return rows, {"event_ids": {sha(x.encode()) for x in events}, "families": {sha(x.encode()) for x in families}}


def _reserved_artifacts(index, *, deny_test_roots=False):
    # Lexical metadata only: do not resolve/stat/read any reserved test path.
    paths = {os.path.normcase(os.path.normpath(entry[field])) for entry in index["entries"]
             for field in ("prepared_manifest", "windows", "labels")}
    digests = {entry[field+"_sha256"] for entry in index["entries"]
               for field in ("prepared_manifest", "windows", "labels")}
    for entry in index["entries"]:
        for name, digest in entry.get("payload_artifacts", {}).items():
            paths.add(os.path.normcase(os.path.normpath(str(Path(entry["prepared_manifest"]).parent/name))))
            digests.add(digest)
    roots = {os.path.normcase(os.path.normpath(str(Path(entry[field]).parent)))
             for entry in index["entries"] if entry["partition"] == "test"
             for field in ("prepared_manifest", "windows", "labels")} if deny_test_roots else set()
    return paths, digests, roots


def _label_document(entry, raw, reserved=None):
    value = strict_json(raw)
    _fields(value, {"schema_version", "kind", "windows_sha256", "annotation_sources", "labels"}, "state annotations")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1 or value["kind"] != "independent_window_state_labels" or value["windows_sha256"] != entry["windows_sha256"]:
        raise ValueError("labels not bound to these exact measured windows")
    sources = value["annotation_sources"]
    if not isinstance(sources, dict) or not 0 < len(sources) <= 256:raise ValueError("bounded independent operator/protected audit evidence required")
    for ref, source in sources.items():
        _fields(source, {"kind", "path", "sha256"}, "annotation evidence")
        if not isinstance(source["path"], str) or not Path(source["path"]).is_absolute() or not _digest(source["sha256"]):
            raise ValueError("absolute independently pinned annotation evidence required")
        if not _text(ref) or source["kind"] not in {"operator_action_result", "protected_target_audit"} or source["path"] in {entry["windows"], entry["prepared_manifest"], entry["labels"]}:
            raise ValueError("independent annotation source required")
        if reserved is not None:
            paths, digests, roots = reserved
            candidate = os.path.normcase(os.path.normpath(source["path"]))
            if (not isinstance(source["path"], str) or
                    candidate in paths or source["sha256"] in digests or
                    any(Path(candidate).is_relative_to(root) for root in roots)):
                raise ValueError("annotation evidence references a reserved cohort/test artifact")
        _read(source["path"], source["sha256"])
    return value


def load_labels(entry, rows, raw=None, *, reserved=None):
    value = _label_document(entry, _read(entry["labels"], entry["labels_sha256"], 32 * 1024 * 1024) if raw is None else raw, reserved)
    sources = value["annotation_sources"]
    labels = value["labels"]
    if not isinstance(labels, list) or len(labels) != len(rows):raise ValueError("every observed window needs explicit known/unknown annotation")
    result = {}
    for label in labels:
        _fields(label, {"family_id", "window_index", "state_label", "evidence_refs"}, "window annotation")
        if not _text(label["family_id"]) or type(label["window_index"]) is not int or label["window_index"] < 0:
            raise ValueError("exact observed entity/window annotation key required")
        state = label["state_label"]
        if state is not None and (type(state) is not int or not 0 <= state <= 5):raise ValueError("state must be q0-q5 or explicit unknown null")
        refs = label["evidence_refs"]
        if not isinstance(refs, list) or not 0 < len(refs) <= 16 or not all(isinstance(ref, str) and ref in sources for ref in refs) or len(refs) != len(set(refs)):raise ValueError("annotation evidence refs required")
        key = _key(label)
        if key in result:raise ValueError("duplicate annotation")
        result[key] = state
    if set(result) != {_key(row) for row in rows}:raise ValueError("annotation/observation join mismatch")
    return result


def _load_parts(index, parts, *, labels, cache=None):
    result = {part: [] for part in parts}; truths = {part: {} for part in parts}; inventory = {part: {"event_ids": set(), "families": set()} for part in parts}
    seen_keys = {part: set() for part in parts}; clocks = {part: {} for part in parts}
    reserved = _reserved_artifacts(index, deny_test_roots=labels and "test" not in parts)
    for entry in index["entries"]:
        part = entry["partition"]
        if part not in parts:continue
        rows, observed = load_observations(entry)
        keys = {_key(row) for row in rows}
        if seen_keys[part] & keys:raise ValueError("overlapping windows across captures")
        seen_keys[part].update(keys)
        for row in rows:
            clock = (row["clock_domain"], row["run_start_epoch"], row["window_seconds"])
            if row["family_id"] in clocks[part] and clocks[part][row["family_id"]] != clock:raise ValueError("continuous entity clock changed between captures")
            clocks[part][row["family_id"]] = clock
        if cache is not None:cache[entry["capture_id"]] = rows
        if inventory[part]["event_ids"] & observed["event_ids"]:raise ValueError("overlapping capture stable event IDs")
        for kind in observed:inventory[part][kind].update(observed[kind])
        if labels:
            joined = load_labels(entry, rows, reserved=reserved)
            if set(joined) & set(truths[part]):raise ValueError("overlapping windows across captures")
            truths[part].update(joined)
        result[part].extend(rows)
        if sum(len(values) for values in result.values()) > 200000 or sum(len(item["event_ids"]) for item in inventory.values()) > 1000000:
            raise ValueError("cohort exceeds bounded windows/events")
    names = sorted(parts)
    for position, first in enumerate(names):
        for second in names[position+1:]:
            if any(inventory[first][kind] & inventory[second][kind] for kind in ("event_ids", "families")):
                raise ValueError("observed identity/event split leakage")
    return result, truths, inventory


def _labeled(features, truth):
    return [({**row, "state_label": truth[_key(row)]}, values) for row, values in features if truth[_key(row)] is not None]


def _sequence_fit(features, truth):
    groups = defaultdict(list); counts = np.ones((6, 6)); initial = np.full(6, .5); skipped = 0
    for row, _ in features:groups[row["family_id"]].append(row)
    for rows in groups.values():
        rows.sort(key=lambda row: row["window_index"])
        first = truth[_key(rows[0])]
        if first is not None:initial[first] += 1
        for left, right in zip(rows, rows[1:]):
            a, b = truth[_key(left)], truth[_key(right)]
            if a is None or b is None or right["window_index"] != left["window_index"] + 1:skipped += 1;continue
            counts[a, b] += 1
    return counts / counts.sum(axis=1, keepdims=True), initial / initial.sum(), skipped


def _check_output(path):
    path = Path(path)
    if not path.is_absolute() or path.exists() or path.is_symlink():raise ValueError("new absolute output directory required")
    _canonical(path.parent, directory=True)
    return path


def _new_output(path):
    path = _check_output(path)
    path.mkdir(mode=0o700)
    return path


def _json_file(path, value):
    raw = (json.dumps(value, indent=2, allow_nan=False) + "\n").encode()
    with path.open("xb") as handle:handle.write(raw);handle.flush();os.fsync(handle.fileno())
    return sha(raw)


def fit(index_path, index_sha256, output):
    _check_output(output)
    index = load_index(index_path, index_sha256)
    raw, truth, inventory = _load_parts(index, {"train", "validation"}, labels=True)
    # Clean observations are vectorized independently per partition BEFORE GT is
    # joined. Unlabeled windows retain their real observed prefix/history.
    features = {part: vectorize_records(copy.deepcopy(rows)) for part, rows in raw.items()}
    known = {part: _labeled(features[part], truth[part]) for part in features}
    train_states = {row["state_label"] for row, _ in known["train"]}
    if train_states != set(range(6)):raise ValueError("measured training cohort missing states q0-q5: " + str(sorted(set(range(6))-train_states)))
    if len(known["train"]) < 12:raise ValueError("state estimator requires at least twelve known train windows")
    if sum(row["state_label"] == 0 for row, _ in known["train"]) < 5:raise ValueError("five benign TRAIN rows are a software minimum, not statistical power")
    if not {0}.issubset({row["state_label"] for row, _ in known["validation"]}) or not any(row["state_label"] > 0 for row, _ in known["validation"]):
        raise ValueError("validation needs independently labeled benign and attack observations")
    anomaly = RobustAnomalyModel(CORPORATE_P2_BASE).fit([values for _, values in known["train"]], [int(row["state_label"] > 0) for row, _ in known["train"]])
    for rows in features.values():
        for _, values in rows:values["anomaly_score"] = anomaly.score_one(values)["anomaly_score"]
    transition, prior, skipped = _sequence_fit(features["train"], truth["train"])
    models, thresholds, uncertainty = {}, {}, {}; validation = {}
    policy = index["decision_policy"]
    labeled_val = [i for i, (row, _) in enumerate(features["validation"]) if truth["validation"][_key(row)] is not None]
    for tier, cols in FEATURES.items():
        model = fit_state(known["train"], cols);models[tier] = model
        probabilities = model.predict_proba(X(features["validation"], cols))
        if tier == "P3":probabilities = causal_filter(features["validation"], probabilities, transition, prior)
        probabilities = probabilities[labeled_val]
        rows = known["validation"]
        thresholds[tier] = choose_threshold(rows, probabilities, max_fpr=policy["max_validation_fpr"])
        uncertainty[tier] = calibrate_uncertainty(probabilities, np.array([row["state_label"] for row, _ in rows]),
            [observed_source_mask(row) for row, _ in rows], max_selective_risk=policy["max_selective_risk"],
            min_coverage=policy["min_coverage"], min_sources=policy["min_sources"])
        validation[tier] = {"attack_threshold": thresholds[tier], "uncertainty": uncertainty[tier]}
    bundle = {"state_models": models, "anomaly_model": anomaly, "technique_classifier": None,
        "behavior_claims": BEHAVIOR_UNAVAILABLE, "transition_matrix": transition, "initial_state_prior": prior,
        "attack_thresholds": thresholds, "uncertainty_thresholds": uncertainty, "feature_sets": FEATURES,
        "training_contract": "measured-corporate-state-only-v1", "feature_schema_id": CORPORATE_FEATURE_SCHEMA_ID}
    out = _new_output(output)
    joblib.dump(bundle, out / "models.joblib")
    model_sha = sha((out / "models.joblib").read_bytes())
    report = {"kind": "measured_corporate_state_only_candidate", "cohort_index_sha256": index_sha256,
        "models_sha256": model_sha, "behavior_claims": BEHAVIOR_UNAVAILABLE, "feature_schema_id": CORPORATE_FEATURE_SCHEMA_ID,
        "test_bodies_opened": False, "test_evaluated": False, "validation": validation,
        "group_components": index["_group_components"], "sequence_unknown_or_gap_pairs_skipped": skipped,
        "partitions": {part: {"observed_windows": len(features[part]), "known_state_windows": len(known[part]),
            "unknown_state_windows": len(features[part])-len(known[part]),
            "state_support": {"q"+str(q): sum(row["state_label"] == q for row, _ in known[part]) for q in range(6)}} for part in features},
        "fit_inventory": {part: {key: sorted(values) for key, values in item.items()} for part, item in inventory.items()},
        "decision_policy": policy, "anomaly_fit": "benign train only; fixed anomaly hyperparameters; five rows is implementation minimum",
        "runtime_requirement": "explicit corporate feature registry, native-outcome evidence profile and unavailable behavior-claims branch; no synthetic technique classifier reused",
        "limits": ["Annotation/source authenticity and independence rely on the separately trusted operator index.",
                   "Validation gate selection is not a probability calibration or enterprise accuracy result.",
                   "P3 inference retains existing discrete observed-window filter semantics, including gaps."],
        "source_sha256": {name: sha((Path(__file__).parent/name).read_bytes()) for name in
            ("corporate_train.py", "r07_features.py", "r07_models.py", "state_estimator.py", "anomaly_model.py", "uncertainty.py",
             "enterprise_context.py", "deployment/native-state-sensor/prepare_windows.py")},
        "packages": {name: version(name) for name in ("numpy", "scikit-learn", "joblib")}}
    manifest_sha = _json_file(out / "training-manifest.json", report)
    return {"status": "state_only_candidate_fitted_not_tested_or_deployed", "models_sha256": model_sha,
            "training_manifest_sha256": manifest_sha, "behavior_claims": BEHAVIOR_UNAVAILABLE}


def _full_gate_predictions(index, bundle, bundle_sha256):
    """Replay each independently acquired episode at its actual receipt watermark.

    This is historical replay, not a live inference latency measurement. Native
    facts and authorization association must be reloaded from protected-source
    payloads; cached normalized training rows cannot supply those assertions.
    """
    from evaluator_runtime import evaluate_windows
    bundle = copy.deepcopy(bundle)
    bundle["_runtime_model_sha256"] = bundle_sha256
    predictions, episodes = {}, []
    for entry in index["entries"]:
        if entry["partition"] != "test":continue
        records, profile, native, manifest, context = load_authorized_observations(entry)
        watermark = max(event["received_s"] for row in records for event in row["events"])
        episode = {"capture_id": entry["capture_id"], "prepared_manifest_sha256": entry["prepared_manifest_sha256"],
                   "evaluation_time_s": watermark, "clock_domain": "run_relative",
                   "authorization_snapshot_sha256": context.snapshot_sha256,
                   "native_snapshot_sha256": native.snapshot_hash if native is not None else None}
        for tier in FEATURES:
            result = evaluate_windows(copy.deepcopy(records), bundle, enterprise_profile=profile,
                evaluation_time_s=watermark, evaluation_clock_domain="run_relative", native_evidence=native,
                authorization_evidence=context, variant=tier)
            for row in result["results"]:
                key = _key(row)
                models = predictions.setdefault(key, {})
                if tier in models:raise ValueError("duplicate full-gate test prediction")
                models[tier] = row
        episodes.append(episode)
    return predictions, episodes


def score_test(index_path, index_sha256, bundle_path, bundle_sha256, manifest_path, manifest_sha256, output,
               *, include_enterprise_gates=False):
    _check_output(output)
    index = load_index(index_path, index_sha256)
    trained = strict_json(_read(manifest_path, manifest_sha256, 64 * 1024 * 1024))
    if (trained.get("kind") != "measured_corporate_state_only_candidate" or trained.get("test_bodies_opened") is not False or
            set(trained.get("fit_inventory", {})) != {"train", "validation"} or
            trained.get("cohort_index_sha256") != index_sha256 or trained.get("models_sha256") != bundle_sha256 or
            trained.get("behavior_claims") != BEHAVIOR_UNAVAILABLE or trained.get("feature_schema_id") != CORPORATE_FEATURE_SCHEMA_ID):
        raise ValueError("held-out reservation/model provenance mismatch")
    raw_bundle = _read(bundle_path, bundle_sha256, 256 * 1024 * 1024)
    cache = {}
    raw, _, inventory = _load_parts(index, {"test"}, labels=False, cache=cache)
    for fit_inventory in trained["fit_inventory"].values():
        if any(set(fit_inventory[key]) & inventory["test"][key] for key in ("event_ids", "families")):
            raise ValueError("test overlaps fitted observed event/identity inventory")
    # Pin the COMPLETE test labels before any prediction, without parsing or
    # joining their states. Separate score is the first command to open them.
    labels_raw = {entry["capture_id"]: _read(entry["labels"], entry["labels_sha256"], 32 * 1024 * 1024)
                  for entry in index["entries"] if entry["partition"] == "test"}
    reserved = _reserved_artifacts(index)
    for entry in index["entries"]:
        if entry["partition"] == "test":_label_document(entry, labels_raw[entry["capture_id"]], reserved)
    import io
    bundle = joblib.load(io.BytesIO(raw_bundle))
    if (bundle.get("technique_classifier") is not None or bundle.get("behavior_claims") != BEHAVIOR_UNAVAILABLE or
            bundle.get("feature_schema_id") != CORPORATE_FEATURE_SCHEMA_ID):
        raise ValueError("explicit state-only bundle required")
    if any(tuple(bundle["feature_sets"].get(tier, ())) != cols for tier, cols in FEATURES.items()):raise ValueError("feature schema mismatch")
    rows = vectorize_records(copy.deepcopy(raw["test"]))
    for _, values in rows:values["anomaly_score"] = bundle["anomaly_model"].score_one(values)["anomaly_score"]
    probabilities, decisions, predictions = {}, {}, []
    for tier, cols in FEATURES.items():
        p = bundle["state_models"][tier].predict_proba(X(rows, cols))
        if tier == "P3":p = causal_filter(rows, p, bundle["transition_matrix"], bundle["initial_state_prior"])
        if p.shape != (len(rows), 6) or not np.isfinite(p).all():raise ValueError("six-state probability shape required")
        probabilities[tier] = p
        decisions[tier] = [window_decision(value, observed_source_mask(row), bundle["attack_thresholds"][tier], bundle["uncertainty_thresholds"][tier]) for (row, _), value in zip(rows, p)]
    for i, (row, _) in enumerate(rows):predictions.append({"family_id": row["family_id"], "window_index": row["window_index"],
        "models": {tier: {"distribution": probabilities[tier][i].tolist(), **decisions[tier][i]} for tier in FEATURES}})
    gated, episodes = _full_gate_predictions(index, bundle, bundle_sha256) if include_enterprise_gates else (None, None)
    if gated is not None and set(gated) != {_key(row) for row, _ in rows}:
        raise ValueError("full-gate and reserved test window inventory disagree")
    out = _new_output(output)
    prediction_sha = _json_file(out / "predictions-before-label-join.json", predictions)
    gated_sha = (_json_file(out/"full-gate-predictions-before-label-join.json",
        [{"family_id": family, "window_index": window, "models": models}
         for (family, window), models in sorted(gated.items())]) if gated is not None else None)
    truth = {}
    for entry in index["entries"]:
        if entry["partition"] == "test":
            labels = load_labels(entry, cache[entry["capture_id"]], labels_raw[entry["capture_id"]], reserved=reserved)
            if set(truth) & set(labels):raise ValueError("duplicate test annotation join")
            truth.update(labels)
    known_indices = [i for i, (row, _) in enumerate(rows) if truth[_key(row)] is not None]
    known = _labeled(rows, truth)
    metrics = {}
    for tier in FEATURES:
        metrics[tier] = ({"raw": evaluate(known, probabilities[tier][known_indices], bundle["attack_thresholds"][tier]),
            "decisions_before_enterprise_evidence_gates": evaluate_decisions(known, probabilities[tier][known_indices], bundle["attack_thresholds"][tier], [decisions[tier][i] for i in known_indices])} if known else None)
        if gated is not None and known:
            gate_rows = [gated[_key(row)][tier] for row, _ in known]
            gate_probabilities = np.asarray([[result["state_distribution"]["q"+str(q)] for q in range(6)] for result in gate_rows])
            metrics[tier]["full_enterprise_evidence_decisions"] = evaluate_decisions(known, gate_probabilities,
                bundle["attack_thresholds"][tier], gate_rows)
    report = {"kind": "held_out_measured_state_only_candidate_evaluation", "models_sha256": bundle_sha256,
        "cohort_index_sha256": index_sha256, "training_manifest_sha256": manifest_sha256,
        "predictions_saved_before_label_join_sha256": prediction_sha, "known_truth_windows": len(known),
        "unknown_truth_windows": len(rows)-len(known), "behavior_claims": BEHAVIOR_UNAVAILABLE, "feature_schema_id": CORPORATE_FEATURE_SCHEMA_ID,
        "metric_denominator": "known independent state annotations only; unknown truth is counted separately",
        "enterprise_evidence_gates_applied": include_enterprise_gates,
        "full_gate_predictions_saved_before_label_join_sha256": gated_sha,
        "full_gate_episodes": episodes, "metrics": metrics,
        "gate_timing": "historical replay at each episode's actual first-receipt watermark; not live inference latency" if include_enterprise_gates else None,
        "scope": ("Held-out measured state decisions with source authorization/native/freshness gates; controlled lab only, not production-transfer proof."
                  if include_enterprise_gates else "State-model/uncertainty candidate only; not deployed full corporate gate, attack campaign efficacy or production-transfer proof.")}
    report_sha = _json_file(out / "report.json", report)
    return {"status": "held_out_state_only_scored", "report_sha256": report_sha, "unknown_truth_windows": report["unknown_truth_windows"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("audit", "fit", "score-test"):
        command = commands.add_parser(action);command.add_argument("--cohort-index", type=Path, required=True);command.add_argument("--cohort-sha256", required=True)
        if action != "audit":command.add_argument("--output", type=Path, required=True)
        if action == "score-test":
            command.add_argument("--bundle", type=Path, required=True);command.add_argument("--bundle-sha256", required=True)
            command.add_argument("--training-manifest", type=Path, required=True);command.add_argument("--training-manifest-sha256", required=True)
            command.add_argument("--include-enterprise-gates", action="store_true",
                help="Require independently admitted V2 sources and report full runtime decisions, including abstentions")
    args = parser.parse_args()
    if args.action == "audit":
        index = load_index(args.cohort_index, args.cohort_sha256)
        result = {"status": "trusted_index_metadata_audited_only", "group_components": index["_group_components"], "observation_or_label_bodies_opened": False}
    elif args.action == "fit":result = fit(args.cohort_index, args.cohort_sha256, args.output)
    else:result = score_test(args.cohort_index, args.cohort_sha256, args.bundle, args.bundle_sha256, args.training_manifest, args.training_manifest_sha256, args.output,
        include_enterprise_gates=args.include_enterprise_gates)
    print(json.dumps(result))


if __name__ == "__main__":main()
