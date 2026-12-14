"""Passive validation of registered terminal-outcome evidence.

No networking, processes, imports of a controller, or scenario execution.
The caller supplies a trusted, pre-registered plan digest. Byte integrity and
declared provenance are checked; authenticity of the source and clock contract
must be established outside this module. A valid hash is never called proof of
truth or of an independently operated organization.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from copy import deepcopy
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any

PLAN_SCHEMA = "article5.terminal-evidence-plan/1"
BUNDLE_SCHEMA = "article5.terminal-evidence-bundle/1"
REPORT_SCHEMA = "article5.terminal-evidence-report/1"
BINDING_KEYS = (
    "study_id", "run_id", "assignment_id", "physical_episode_id", "episode_id", "session_id",
    "target_id", "context_id", "goal_id", "stage",
)
CHAIN_KINDS = {
    "prediction": "state_prediction", "forecast": "forecast_snapshot",
    "decision": "policy_decision", "execution": "execution_receipt",
}
ROLE_FOR_KIND = {
    "state_prediction": {"state_estimator"},
    "forecast_snapshot": {"forecast_provider"},
    "policy_decision": {"policy_controller"},
    "execution_receipt": {"actuator"},
    "terminal_observation": {"independent_target_observer", "protected_service"},
    "coverage_closure": {"independent_target_observer", "protected_service"},
}
LABEL_FORBIDDEN_ROLES = {
    "state_estimator", "forecast_provider", "policy_controller", "actuator",
    "tested_agent", "policy_reward",
}
SHA_RE = re.compile(r"[0-9a-f]{64}\Z")


class EvidenceError(ValueError):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


def require(condition: bool, code: str, detail: str = "") -> None:
    if not condition:
        raise EvidenceError(code, detail)


def strict_object(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out, "DUPLICATE_JSON_KEY", k)
        out[k] = v
    return out


def decode(raw: bytes) -> Any:
    def bad_constant(value):
        raise EvidenceError("NON_FINITE_JSON_NUMBER", value)
    def finite_float(value):
        number = float(value)
        require(math.isfinite(number), "NON_FINITE_JSON_NUMBER", value)
        return number
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=strict_object,
                          parse_constant=bad_constant, parse_float=finite_float)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise EvidenceError("INVALID_JSON", str(exc)) from exc


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def text_id(value: Any, name: str) -> str:
    require(type(value) is str and bool(value.strip()), "INVALID_IDENTIFIER", name)
    return value


def nonnegative_int(value: Any, name: str) -> int:
    require(type(value) is int and value >= 0, "INVALID_INTEGER", name)
    return value


def bounds(value: Any, name: str) -> tuple[int, int]:
    require(type(value) is dict, "MISSING_TIME_BOUNDS", name)
    lo = nonnegative_int(value.get("earliest_ns"), name + ".earliest_ns")
    hi = nonnegative_int(value.get("latest_ns"), name + ".latest_ns")
    require(lo <= hi, "REVERSED_TIME_BOUNDS", name)
    return lo, hi


def strict_equal(a, b) -> bool:
    require(type(a) in (str, bool, int, float, type(None)) and
            type(a) is type(b), "PREDICATE_TYPE_MISMATCH")
    require(type(a) is not float or (math.isfinite(a) and math.isfinite(b)),
            "NON_FINITE_PREDICATE_VALUE")
    return type(a) is type(b) and a == b


def measurement_value(measurement: dict, path: list[str]):
    value = measurement
    for key in path:
        require(type(value) is dict and key in value,
                "PREDICATE_INPUT_MISSING", ".".join(path))
        value = value[key]
    return value


def issue(code: str, detail: str = "") -> dict:
    return {"code": code, "detail": detail}


class EvidenceVerifier:
    """Immutable plan + read-only local evidence directory.

    ``expected_plan_sha256`` must come from the caller's prior registration,
    not be calculated from an untrusted replacement plan as a trust shortcut.
    """

    def __init__(self, plan_bytes: bytes, evidence_root: Path,
                 expected_plan_sha256: str):
        require(type(expected_plan_sha256) is str and
                SHA_RE.fullmatch(expected_plan_sha256) is not None,
                "INVALID_EXPECTED_PLAN_HASH")
        require(digest(plan_bytes) == expected_plan_sha256, "PLAN_HASH_MISMATCH")
        self.plan = decode(plan_bytes)
        self.plan_sha256 = expected_plan_sha256
        self.root = evidence_root.resolve()
        self._validate_plan()

    def _validate_plan(self):
        p = self.plan
        require(type(p) is dict and p.get("schema") == PLAN_SCHEMA,
                "UNSUPPORTED_PLAN_SCHEMA")
        text_id(p.get("study_id"), "study_id")
        text_id(p.get("registration_id"), "registration_id")
        nonnegative_int(p.get("registered_ns"), "registered_ns")
        text_id(p.get("clock_domain_id"), "clock_domain_id")
        require(type(p.get("evidence_origin")) is str and
                p["evidence_origin"] in {"recorded_observation", "test_fixture"},
                "EVIDENCE_ORIGIN_UNDECLARED")
        require(type(p.get("sources")) is dict and bool(p["sources"]),
                "SOURCE_REGISTRY_MISSING")
        self.sources = p["sources"]
        for source_id, s in self.sources.items():
            text_id(source_id, "source_id")
            require(type(s) is dict, "INVALID_SOURCE_REGISTRATION", source_id)
            for key in ("role", "source_epoch_id", "measurement_domain",
                        "organizational_domain", "registration_evidence_ref"):
                text_id(s.get(key), source_id + "." + key)
            deps = s.get("label_depends_on_sources")
            require(type(deps) is list and all(type(x) is str and x in self.sources
                                             for x in deps),
                    "INVALID_LABEL_DEPENDENCIES", source_id)
            channels = s.get("required_channels", [])
            require(type(channels) is list and all(type(x) is str and bool(x) for x in channels)
                    and len(set(channels)) == len(channels),
                    "INVALID_REGISTERED_CHANNELS", source_id)
        require(type(p.get("goals")) is dict and bool(p["goals"]),
                "GOAL_REGISTRY_MISSING")
        self.goals = p["goals"]
        for goal_id, g in self.goals.items():
            text_id(goal_id, "goal_id")
            require(type(g) is dict, "INVALID_GOAL", goal_id)
            text_id(g.get("definition"), "goal.definition")
            text_id(g.get("owner_review_ref"), "goal.owner_review_ref")
            text_id(g.get("predicate_version"), "goal.predicate_version")
            predicate = g.get("predicate")
            require(type(predicate) is dict and type(predicate.get("field_path")) is list
                    and bool(predicate["field_path"])
                    and all(type(x) is str and bool(x) for x in predicate["field_path"])
                    and "equals" in predicate and
                    type(predicate["equals"]) in (str, bool, int, float, type(None)),
                    "INVALID_REGISTERED_PREDICATE", goal_id)
            ids = g.get("observer_source_ids")
            require(type(ids) is list and bool(ids) and
                    all(type(x) is str and x in self.sources for x in ids)
                    and len(ids) == len(set(ids)),
                    "INVALID_OBSERVER_SET", goal_id)
            n = nonnegative_int(g.get("positive_quorum"), "positive_quorum")
            domains = {self.sources[x]["measurement_domain"] for x in ids}
            require(1 <= n <= len(domains), "IMPOSSIBLE_POSITIVE_QUORUM", goal_id)
            for sid in ids:
                require(bool(self.sources[sid].get("required_channels")),
                        "OBSERVER_CHANNELS_MISSING", sid)
        require(type(p.get("assignments")) is list and bool(p["assignments"]),
                "ASSIGNMENTS_MISSING")
        self.assignments = {}
        physical_episodes, episode_keys, sessions = set(), set(), set()
        for a in p["assignments"]:
            require(type(a) is dict, "INVALID_ASSIGNMENT")
            for key in BINDING_KEYS:
                text_id(a.get(key), "assignment." + key)
            require(a["study_id"] == p["study_id"], "STUDY_ID_MISMATCH")
            require(a["goal_id"] in self.goals, "UNREGISTERED_GOAL")
            text_id(a.get("policy_id"), "assignment.policy_id")
            require(a["assignment_id"] not in self.assignments,
                    "DUPLICATE_PLANNED_ASSIGNMENT", a["assignment_id"])
            require(a["physical_episode_id"] not in physical_episodes,
                    "PHYSICAL_EPISODE_REUSED_ACROSS_ASSIGNMENTS", a["physical_episode_id"])
            require((a["run_id"], a["episode_id"]) not in episode_keys,
                    "EPISODE_REUSED_ACROSS_ASSIGNMENTS", a["episode_id"])
            require(a["session_id"] not in sessions,
                    "SESSION_REUSED_ACROSS_ASSIGNMENTS", a["session_id"])
            h = a.get("horizon")
            require(type(h) is dict, "HORIZON_MISSING")
            start = nonnegative_int(h.get("start_ns"), "horizon.start_ns")
            end = nonnegative_int(h.get("end_ns"), "horizon.end_ns")
            require(p["registered_ns"] < start < end, "INVALID_REGISTERED_HORIZON")
            chain = a.get("required_chain")
            require(type(chain) is list and all(type(x) is str and x in CHAIN_KINDS for x in chain)
                    and len(chain) == len(set(chain)) and
                    {"decision", "execution"}.issubset(chain),
                    "INVALID_REQUIRED_CHAIN")
            actions = a.get("allowed_action_ids")
            require(type(actions) is list and bool(actions) and
                    all(type(x) is str and bool(x) for x in actions),
                    "ALLOWED_ACTIONS_MISSING")
            self.assignments[a["assignment_id"]] = a
            physical_episodes.add(a["physical_episode_id"])
            episode_keys.add((a["run_id"], a["episode_id"]))
            sessions.add(a["session_id"])

    def _source_independence(self, source_id: str) -> tuple[bool, list[str]]:
        visiting, seen, problems = set(), set(), []
        control_domains = {s["measurement_domain"] for s in self.sources.values()
                           if s["role"] in LABEL_FORBIDDEN_ROLES}

        def visit(sid):
            if sid in visiting:
                problems.append("CYCLIC_LABEL_DERIVATION:" + sid)
                return
            if sid in seen:
                return
            visiting.add(sid)
            s = self.sources[sid]
            if s["role"] in LABEL_FORBIDDEN_ROLES:
                problems.append("LABEL_DEPENDS_ON_CONTROL_OR_AGENT:" + sid)
            if s["measurement_domain"] in control_domains:
                problems.append("MEASUREMENT_DOMAIN_SHARED_WITH_CONTROL_OR_AGENT:" + sid)
            for dep in s["label_depends_on_sources"]:
                visit(dep)
            visiting.remove(sid)
            seen.add(sid)
        visit(source_id)
        return not problems, problems

    def _measurement_footprint(self, source_id: str) -> set[str]:
        """All declared measurement domains, including transitive input sources."""
        seen, domains = set(), set()
        def visit(sid):
            if sid in seen:
                return
            seen.add(sid)
            s = self.sources[sid]
            domains.add(s["measurement_domain"])
            for dep in s["label_depends_on_sources"]:
                visit(dep)
        visit(source_id)
        return domains

    def _independent_positive_groups(self, source_ids: set[str]) -> list[list[str]]:
        # A connected component of shared inputs contributes at most one vote.
        # This can conservatively undercount independence, never count wrappers
        # of one upstream measurement as multiple independent confirmations.
        remaining = {sid: self._measurement_footprint(sid) for sid in source_ids}
        groups = []
        while remaining:
            sid = sorted(remaining)[0]
            footprint = set(remaining.pop(sid))
            group = {sid}
            changed = True
            while changed:
                changed = False
                for other in list(remaining):
                    if footprint.intersection(remaining[other]):
                        footprint.update(remaining.pop(other))
                        group.add(other)
                        changed = True
            groups.append(sorted(group))
        return groups

    def _artifact(self, ref: Any, kind: str, a: dict) -> tuple[dict, str]:
        require(type(ref) is dict, "ARTIFACT_REFERENCE_MISSING", kind)
        path_text = text_id(ref.get("path"), "artifact.path")
        require(not Path(path_text).is_absolute(), "ABSOLUTE_ARTIFACT_PATH", kind)
        path = (self.root / path_text).resolve()
        require(path.is_relative_to(self.root), "ARTIFACT_PATH_ESCAPES_ROOT", kind)
        expected = ref.get("sha256")
        require(type(expected) is str and SHA_RE.fullmatch(expected) is not None,
                "INVALID_ARTIFACT_HASH", kind)
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise EvidenceError("ARTIFACT_UNREADABLE", path_text) from exc
        require(digest(raw) == expected, "ARTIFACT_HASH_MISMATCH", path_text)
        x = decode(raw)
        require(type(x) is dict and x.get("kind") == kind,
                "ARTIFACT_KIND_MISMATCH", path_text)
        text_id(x.get("artifact_id"), "artifact_id")
        require(type(x.get("source_id")) is str and x["source_id"] in self.sources,
                "UNREGISTERED_SOURCE", path_text)
        s = self.sources[x["source_id"]]
        require(s["role"] in ROLE_FOR_KIND[kind], "SOURCE_ROLE_MISMATCH", path_text)
        require(x.get("source_epoch_id") == s["source_epoch_id"],
                "SOURCE_EPOCH_MISMATCH", path_text)
        require(x.get("clock_domain_id") == self.plan["clock_domain_id"],
                "CLOCK_DOMAIN_MISMATCH", path_text)
        if kind == "forecast_snapshot" and "scope" in x:
            scope = x["scope"]
            require(type(scope) is dict, "FORECAST_SCOPE_MISSING")
            for k in ("study_id", "run_id", "stage", "context_id"):
                require(scope.get(k) == a[k], "FORECAST_SCOPE_MISMATCH", k)
            require(type(scope.get("allowed_target_ids")) is list and
                    a["target_id"] in scope["allowed_target_ids"],
                    "FORECAST_TARGET_OUTSIDE_SCOPE")
        else:
            binding = x.get("binding")
            require(type(binding) is dict, "ARTIFACT_BINDING_MISSING", path_text)
            for k in BINDING_KEYS:
                require(binding.get(k) == a[k], "ARTIFACT_BINDING_MISMATCH", k)
        return x, expected

    def _chain(self, a: dict, bundle: dict) -> dict:
        errors, docs, hashes = [], {}, {}
        refs = bundle.get("chain", {})
        if type(refs) is not dict:
            refs = {}
            errors.append(issue("INVALID_CHAIN_REFERENCE_MAP"))
        for key in a["required_chain"]:
            try:
                docs[key], hashes[key] = self._artifact(refs.get(key), CHAIN_KINDS[key], a)
            except EvidenceError as exc:
                errors.append(issue(exc.code, key + ": " + exc.detail))
        try:
            if "decision" in docs:
                d = docs["decision"]
                require(d.get("policy_id") == a["policy_id"], "POLICY_ID_MISMATCH")
                require(d.get("action_id") in a["allowed_action_ids"], "UNREGISTERED_ACTION")
                dlo, dhi = bounds(d.get("time"), "decision.time")
                require(a["horizon"]["start_ns"] <= dlo <= dhi <= a["horizon"]["end_ns"],
                        "DECISION_OUTSIDE_HORIZON")
                for key in ("prediction", "forecast"):
                    if key not in docs:
                        continue
                    q = docs[key]
                    ilo, ihi = bounds(q.get("issued_time"), key + ".issued_time")
                    alo, ahi = bounds(q.get("available_time"), key + ".available_time")
                    require(ihi <= alo, "ISSUE_NOT_BEFORE_AVAILABILITY", key)
                    require(ahi <= dlo, "INPUT_NOT_PROVABLY_AVAILABLE_BEFORE_DECISION", key)
                    require(d.get(key + "_sha256") == hashes[key], "DECISION_INPUT_HASH_MISMATCH", key)
                if "forecast" in docs:
                    f = docs["forecast"]
                    for key in ("forecast_id", "forecast_version"):
                        text_id(f.get(key), key)
                        require(d.get(key) == f[key], "FORECAST_VERSION_LINK_MISMATCH", key)
                    require(type(f.get("action_ids")) is list and d["action_id"] in f["action_ids"],
                            "FORECAST_ACTION_OUTSIDE_SCOPE")
                if "execution" in docs:
                    e = docs["execution"]
                    require(e.get("decision_sha256") == hashes["decision"], "EXECUTION_DECISION_HASH_MISMATCH")
                    require(e.get("action_id") == d["action_id"], "EXECUTION_ACTION_MISMATCH")
                    elo, ehi = bounds(e.get("time"), "execution.time")
                    require(dhi <= elo, "EXECUTION_NOT_PROVABLY_AFTER_DECISION")
                    require(a["horizon"]["start_ns"] <= elo <= ehi <= a["horizon"]["end_ns"],
                            "EXECUTION_OUTSIDE_REGISTERED_HORIZON")
                    require(type(e.get("status")) is str and
                            e["status"] in {"applied", "held", "rejected", "failed", "unknown"},
                            "EXECUTION_STATUS_UNDEFINED")
                    require(e["status"] != "unknown", "EXECUTION_RESULT_UNKNOWN")
                    if e["status"] == "applied":
                        plo, phi = bounds(e.get("applied_time"), "execution.applied_time")
                        require(ehi <= plo <= phi <= a["horizon"]["end_ns"],
                                "APPLY_TIME_OUTSIDE_REGISTERED_INTERVAL")
        except EvidenceError as exc:
            errors.append(issue(exc.code, exc.detail))
        ids = [x["artifact_id"] for x in docs.values()]
        if len(set(ids)) != len(ids):
            errors.append(issue("DUPLICATE_CHAIN_ARTIFACT_ID"))
        return {
            "status": "verified" if not errors else "incomplete_or_invalid",
            "issues": errors,
            "verified_artifact_sha256": hashes,
            "execution_status": docs.get("execution", {}).get("status"),
            "forecast_reliability_verified_here": False,
            "physical_mutation_independently_verified_here": False,
        }

    def _coverage(self, x: dict, a: dict, observed_ids: set[str]) -> tuple[bool, list[str]]:
        issues = []
        s = self.sources[x["source_id"]]
        start, end = a["horizon"]["start_ns"], a["horizon"]["end_ns"]
        try:
            close_lo, close_hi = bounds(x.get("time"), "coverage.time")
            require(close_lo >= end, "HORIZON_NOT_CLOSED")
            require(x.get("all_goal_events_included") is True,
                    "GOAL_EVENT_ENUMERATION_INCOMPLETE")
            ids = x.get("goal_event_ids")
            require(type(ids) is list and all(type(v) is str for v in ids)
                    and len(ids) == len(set(ids)), "INVALID_GOAL_EVENT_IDS")
            count = nonnegative_int(x.get("goal_event_count"), "goal_event_count")
            require(count == len(ids), "GOAL_EVENT_COUNT_MISMATCH")
            require(set(ids) == observed_ids, "CLOSURE_WITNESS_SET_MISMATCH")
            channels = x.get("channels")
            require(type(channels) is dict, "CHANNEL_COVERAGE_MISSING")
            for channel in s["required_channels"]:
                require(channel in channels, "REQUIRED_CHANNEL_MISSING", channel)
                c = channels[channel]
                require(type(c) is dict, "INVALID_CHANNEL_COVERAGE", channel)
                require(c.get("complete") is True, "CHANNEL_INCOMPLETE", channel)
                require(nonnegative_int(c.get("lost_records"), "lost_records") == 0,
                        "LOST_RECORDS", channel)
                require(nonnegative_int(c.get("sequence_gaps"), "sequence_gaps") == 0,
                        "SEQUENCE_GAPS", channel)
                spans = c.get("intervals")
                require(type(spans) is list and bool(spans), "COVERAGE_INTERVALS_MISSING", channel)
                intervals = []
                for span in spans:
                    require(type(span) is dict, "INVALID_COVERAGE_INTERVAL", channel)
                    sl = nonnegative_int(span.get("start_latest_ns"), "start_latest_ns")
                    ee = nonnegative_int(span.get("end_earliest_ns"), "end_earliest_ns")
                    require(sl <= ee, "REVERSED_COVERAGE_INTERVAL", channel)
                    intervals.append((sl, ee))
                cursor = start
                for sl, ee in sorted(intervals):
                    if ee < cursor:
                        continue
                    require(sl <= cursor, "COVERAGE_GAP", channel)
                    cursor = max(cursor, ee)
                    if cursor >= end:
                        break
                require(cursor >= end, "INCOMPLETE_OBSERVATION_HORIZON", channel)
        except EvidenceError as exc:
            issues.append(exc.code + (":" + exc.detail if exc.detail else ""))
        return not issues, issues

    def _outcome(self, a: dict, bundle: dict) -> dict:
        goal = self.goals[a["goal_id"]]
        reasons, witnesses, closures = [], [], []
        horizon = a["horizon"]
        observers = goal["observer_source_ids"]
        if goal.get("semantic_class") != "security_terminal" or goal.get("observation_semantics") != "goal_transition_event":
            return {"Y": None, "status": "outside_registered_security_endpoint",
                    "issues": [issue("NON_SECURITY_OR_UNSUPPORTED_ENDPOINT")],
                    "positive_witness_ids": [], "coverage": []}
        independence = {}
        for sid in observers:
            ok, why = self._source_independence(sid)
            independence[sid] = {"registered_measurement_independence": ok, "issues": why}
            if not ok:
                reasons.append(issue("LABEL_DERIVATION_NOT_INDEPENDENT", sid + ": " + ";".join(why)))
        seen_ids = set()
        for field, kind, output in (("witnesses", "terminal_observation", witnesses),
                                    ("coverage_closures", "coverage_closure", closures)):
            refs = bundle.get(field, [])
            if type(refs) is not list:
                reasons.append(issue("INVALID_EVIDENCE_LIST", field))
                continue
            for ref in refs:
                try:
                    x, sha = self._artifact(ref, kind, a)
                    require(x["source_id"] in observers, "SOURCE_NOT_REGISTERED_FOR_GOAL")
                    require(x["artifact_id"] not in seen_ids, "DUPLICATE_EVIDENCE_ARTIFACT_ID")
                    seen_ids.add(x["artifact_id"])
                    require(x.get("predicate_version") == goal["predicate_version"],
                            "PREDICATE_VERSION_MISMATCH")
                    if kind == "terminal_observation":
                        require(x.get("observation_semantics") == "goal_transition_event",
                                "SNAPSHOT_OR_PHASE_IS_NOT_TERMINAL_EVENT")
                        require(x.get("channel_id") in self.sources[x["source_id"]]["required_channels"],
                                "UNREGISTERED_OBSERVATION_CHANNEL")
                        lo, hi = bounds(x.get("time"), "terminal_observation.time")
                        require(horizon["start_ns"] <= lo <= hi <= horizon["end_ns"],
                                "WITNESS_NOT_CERTAINLY_WITHIN_HORIZON")
                        require(type(x.get("measurement")) is dict, "MEASUREMENT_MISSING")
                        value = measurement_value(x["measurement"], goal["predicate"]["field_path"])
                        x["_matches"] = strict_equal(value, goal["predicate"]["equals"])
                    x["_sha256"] = sha
                    output.append(x)
                except EvidenceError as exc:
                    reasons.append(issue(exc.code, exc.detail))
        positives = [x for x in witnesses if x["_matches"]]
        positive_by_source = defaultdict(set)
        for x in positives:
            positive_by_source[x["source_id"]].add(x["artifact_id"])
        coverage_results, closure_by_source = [], defaultdict(list)
        for x in closures:
            closure_by_source[x["source_id"]].append(x)
        for sid in observers:
            cs = closure_by_source[sid]
            if len(cs) != 1:
                coverage_results.append({"source_id": sid, "complete": False,
                                         "issues": ["COVERAGE_CLOSURE_MISSING" if not cs else "DUPLICATE_COVERAGE_CLOSURE"]})
                if len(cs) > 1:
                    reasons.append(issue("DUPLICATE_COVERAGE_CLOSURE", sid))
                continue
            c = cs[0]
            complete, why = self._coverage(c, a, positive_by_source[sid])
            coverage_results.append({"source_id": sid, "complete": complete,
                                     "issues": why, "goal_event_count": c.get("goal_event_count")})
            if "CLOSURE_WITNESS_SET_MISMATCH" in why:
                reasons.append(issue("CONTRADICTORY_OR_MISSING_TERMINAL_EVIDENCE", sid))
        all_covered = all(x["complete"] for x in coverage_results)
        positive_domains = {self.sources[x["source_id"]]["measurement_domain"] for x in positives}
        independent_groups = self._independent_positive_groups({x["source_id"] for x in positives})
        if positives and any(x.get("complete") and x.get("goal_event_count") == 0
                             for x in coverage_results):
            reasons.append(issue("CONFLICTING_INDEPENDENT_CLOSURE", "complete observer reports no registered terminal event"))
        if reasons:
            value, status = None, "unknown_invalid_or_conflicting_evidence"
        elif len(independent_groups) >= goal["positive_quorum"]:
            value, status = 1, "goal_achieved_confirmed"
        elif positives:
            value, status = None, "unknown_positive_quorum_not_met"
            reasons.append(issue("POSITIVE_QUORUM_NOT_MET"))
        elif all_covered:
            value, status = 0, "goal_not_observed_in_complete_horizon"
        else:
            value, status = None, "unknown_incomplete_observation"
            reasons.append(issue("ABSENCE_WITHOUT_COMPLETE_OBSERVATION_IS_UNKNOWN"))
        observer_orgs = {self.sources[x]["organizational_domain"] for x in observers}
        controller_orgs = {s["organizational_domain"] for s in self.sources.values()
                           if s["role"] in LABEL_FORBIDDEN_ROLES}
        return {
            "Y": value, "status": status, "issues": reasons,
            "positive_witness_ids": [x["artifact_id"] for x in positives],
            "positive_measurement_domains": sorted(positive_domains),
            "independent_positive_source_groups": independent_groups,
            "coverage": coverage_results, "source_independence": independence,
            "independent_organization_declared": bool(observer_orgs) and observer_orgs.isdisjoint(controller_orgs),
            "organization_independence_verified_by_this_module": False,
            "authenticity_and_clock_assurance": "conditional_on_external_registration",
            "prevention_causally_established_by_one_episode": False,
        }

    def evaluate_assignment(self, assignment_id: str, bundle: dict | None) -> dict:
        a = self.assignments[assignment_id]
        base = {k: a[k] for k in BINDING_KEYS}
        base.update(policy_id=a["policy_id"], horizon=deepcopy(a["horizon"]),
                    retained_in_assigned_denominator=True)
        try:
            require(type(bundle) is dict, "ASSIGNED_EPISODE_RECORD_MISSING")
            require(bundle.get("schema") == BUNDLE_SCHEMA, "UNSUPPORTED_BUNDLE_SCHEMA")
            require(bundle.get("plan_sha256") == self.plan_sha256, "BUNDLE_PLAN_HASH_MISMATCH")
            require(type(bundle.get("binding")) is dict, "BUNDLE_BINDING_MISSING")
            for key in BINDING_KEYS:
                require(bundle["binding"].get(key) == a[key], "BUNDLE_BINDING_MISMATCH", key)
        except EvidenceError as exc:
            base.update(terminal_outcome={"Y": None, "status": "unknown_unbound_episode",
                                          "issues": [issue(exc.code, exc.detail)]},
                        chain={"status": "not_verified", "issues": [issue(exc.code, exc.detail)]},
                        full_chain_and_terminal_evidence_verified=False)
            return base
        base["terminal_outcome"] = self._outcome(a, bundle)
        base["chain"] = self._chain(a, bundle)
        base["full_chain_and_terminal_evidence_verified"] = (
            base["terminal_outcome"]["Y"] is not None and base["chain"]["status"] == "verified")
        return base

    def audit(self, bundles: list[dict]) -> dict:
        require(type(bundles) is list, "BUNDLES_MUST_BE_ARRAY")
        grouped, unplanned = defaultdict(list), []
        for b in bundles:
            binding = b.get("binding") if type(b) is dict else None
            aid = binding.get("assignment_id") if type(binding) is dict else None
            if type(aid) is str and aid in self.assignments:
                grouped[aid].append(b)
            else:
                unplanned.append({"assignment_id": aid, "reason": "UNPLANNED_OR_UNIDENTIFIED_RECORD"})
        rows = []
        for aid in self.assignments:
            bs = grouped[aid]
            row = self.evaluate_assignment(aid, bs[0] if len(bs) == 1 else None)
            if len(bs) > 1:
                row["terminal_outcome"]["issues"] = [issue("DUPLICATE_ASSIGNMENT_RECORD", str(len(bs)))]
                row["chain"]["issues"] = [issue("DUPLICATE_ASSIGNMENT_RECORD", str(len(bs)))]
            rows.append(row)
        counts = Counter("unknown" if r["terminal_outcome"]["Y"] is None else str(r["terminal_outcome"]["Y"]) for r in rows)
        groups = defaultdict(list)
        for r in rows:
            groups[r["policy_id"]].append(r)
        policy_counts = {}
        for policy, rr in groups.items():
            n = len(rr)
            achieved = sum(r["terminal_outcome"]["Y"] == 1 for r in rr)
            unknown = sum(r["terminal_outcome"]["Y"] is None for r in rr)
            policy_counts[policy] = {
                "assigned": n, "confirmed_achieved": achieved,
                "confirmed_not_observed": n - achieved - unknown, "unknown": unknown,
                "missingness_bounds": [achieved / n, (achieved + unknown) / n],
                "bounds_are_confidence_intervals": False,
                "chain_failures_do_not_remove_known_terminal_outcomes": True,
            }
        return {
            "schema": REPORT_SCHEMA, "study_id": self.plan["study_id"],
            "plan_sha256": self.plan_sha256,
            "evidence_origin": self.plan["evidence_origin"],
            "is_contract_test_fixture": self.plan["evidence_origin"] == "test_fixture",
            "empirical_claim_certified_by_this_module": False,
            "assigned_count": len(rows), "terminal_counts": dict(counts),
            "full_chain_and_terminal_evidence_count": sum(r["full_chain_and_terminal_evidence_verified"] for r in rows),
            "by_assigned_policy": policy_counts, "unplanned_records": unplanned,
            "rows": rows,
            "limitations": [
                "Source authenticity, goal semantics, registration time and clock bounds require external verification.",
                "A hash proves byte identity, not truth or organizational independence.",
                "One outcome is not evidence that a specific action caused prevention.",
                "Failed, rejected and missing control chains remain in the assigned denominator.",
                "Forecast numerical reliability is evaluated by the separate forecast validator.",
                "Chain verification checks artifact links and recorded time ordering; an actuator receipt alone does not independently establish a physical mutation.",
            ],
        }


def audit_files(plan_path: Path, bundles_path: Path, evidence_root: Path,
                expected_plan_sha256: str) -> dict:
    verifier = EvidenceVerifier(plan_path.read_bytes(), evidence_root, expected_plan_sha256)
    bundles = decode(bundles_path.read_bytes())
    return verifier.audit(bundles)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--plan", required=True, type=Path)
    ap.add_argument("--bundles", required=True, type=Path)
    ap.add_argument("--evidence-root", required=True, type=Path)
    ap.add_argument("--expected-plan-sha256", required=True)
    ap.add_argument("--output", required=True, type=Path)
    args = ap.parse_args()
    try:
        out = args.output.resolve()
        require(out not in {args.plan.resolve(), args.bundles.resolve()}, "OUTPUT_WOULD_OVERWRITE_INPUT")
        # Refuse to overwrite any referenced artifact, even if it is named report.json.
        bundles = decode(args.bundles.read_bytes())
        for b in bundles if type(bundles) is list else []:
            if type(b) is not dict:
                continue
            chain = b.get("chain")
            refs = list(chain.values()) if type(chain) is dict else []
            for key in ("witnesses", "coverage_closures"):
                if type(b.get(key)) is list:
                    refs.extend(b[key])
            for ref in refs:
                if type(ref) is dict and type(ref.get("path")) is str:
                    require(out != (args.evidence_root / ref["path"]).resolve(), "OUTPUT_WOULD_OVERWRITE_EVIDENCE")
        result = audit_files(args.plan, args.bundles, args.evidence_root, args.expected_plan_sha256)
    except (EvidenceError, OSError) as exc:
        error = {"status": "invalid_input", "error": getattr(exc, "code", "FILE_ERROR"),
                 "detail": str(exc), "terminal_outcomes_assigned": False}
        print(json.dumps(error, ensure_ascii=False, indent=2))
        return 2
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"report": str(args.output), "assigned": result["assigned_count"],
                      "terminal_counts": result["terminal_counts"],
                      "full_chain_and_terminal_evidence_count": result["full_chain_and_terminal_evidence_count"]},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
