"""Entity-bound r08b features, positive-prefix history and frozen TRAIN profiles.

No oracle, private case or phase enters this module. The derived admission is
an exact subset/repartition of an already admitted immutable source inventory;
it authenticates no new source facts. Unknown completeness is kept explicit.
"""
from __future__ import annotations

from collections import defaultdict
import copy
import hashlib
import json
import math
from pathlib import Path

import numpy as np

from authorization_evidence import verified_context_admission
from enterprise_inputs_r08 import AdmittedEnterpriseBatch, admit_inputs, validate_enrollment
from r07_features import CORPORATE_P2_BASE, vectorize_records

PROTOCOL_SHA256 = "b2b1fb2dde0dfbeb60240bdb139ee471afd9ef2788293ca7e91d2a27550ce29c"
FEATURE_SCHEMA_ID = "public-entity-positive-prefix-r08b"
LEGACY_NAMES = tuple(CORPORATE_P2_BASE) + ("anomaly_score",)
HISTORY_NAMES = tuple(p+"_"+s for p in ("short", "long") for s in
    ("event_count", "prior_event_count", "route_diversity", "target_diversity", "new_route_count", "new_target_count"))
ACTION_NAMES = ("time_since_known_change", "old_binding_attempts", "repeat_name_resolution",
                "new_target_discovery", "operation_changes_after_known_change")
ACTION_QUALITY_NAMES=("defender_ledger_available",)
BASE_NAMES = tuple(n for n in CORPORATE_P2_BASE if n not in
                   {"rate_per_s", "new_route_fraction", "new_object_count"})
RAW_NAMES = BASE_NAMES + ("observed_density_per_s", "train_new_route_fraction", "train_new_object_fraction",
                         "inter_event_gap_mean_s", "inter_event_gap_cv") + HISTORY_NAMES
_ENTROPY = {"method_entropy_bits", "route_entropy_bits", "status_entropy_bits", "operation_entropy", "flow_port_entropy_bits"}
_DURATION = {"inter_event_gap_mean_s", "time_since_known_change"}
_FRACTION = {n for n in RAW_NAMES if "fraction" in n or n.startswith("source_") and "score" in n} | {"inter_event_gap_cv"}
QUALITY_NAMES = ("sparse_n1", "sparse_n2", "sparse_n3plus", "role_available",
                 "identity_authenticated", "identity_anonymous", "coverage_unobserved")
PROFILE_NAMES = tuple("profile_tier_"+str(i) for i in range(4)) + ("normal_baseline_available", "anomaly_score", "anomaly_available")
HIERARCHY = (("service_class", "authentication_class", "business_role"),
             ("service_class", "authentication_class"), ("service_class",), ())


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def sha(value):return hashlib.sha256(canonical(value)).hexdigest()


def load_protocol():
    raw = (Path(__file__).parent/"config/enterprise_research_r08b.json").read_bytes().decode("utf-8").replace("\r\n", "\n").encode()
    if b"\r" in raw or hashlib.sha256(raw).hexdigest() != PROTOCOL_SHA256:
        raise ValueError("frozen UTF8-LF r08b protocol pin mismatch")
    value = json.loads(raw)
    if value["protocol_id"] != "lab02-enterprise-entity-r08b":raise ValueError("wrong entity protocol")
    return value


def _time(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("finite nonnegative original time required")
    return float(value)


def _role(mapping, binding, epoch):
    principal = binding.get("principal_id")
    matches = [v["role"] for v in mapping["principal_roles"] if principal is not None
               and v["principal_id"] == principal and v["valid_from_epoch"] <= epoch < v["valid_until_epoch"]]
    return matches[0] if len(matches) == 1 else None


def prepare_entity_windows(batch, *, window_seconds=2.0):
    """Derive entity windows by occurrence, preserving all receipts and events.

    Unresolved identities are retained as unavailable aggregate rows, never
    borrowed identities. A public session is not proof of a physical agent.
    """
    load_protocol()
    if not isinstance(batch, AdmittedEnterpriseBatch):raise ValueError("protected source batch required")
    if type(window_seconds) not in (int, float) or window_seconds not in (0.2, 1.0, 2.0):
        raise ValueError("preregistered occurrence-window duration required")
    source = batch.normalized_records()  # Recheck original COMPLETE snapshot first.
    # ContextAdmission.provenance is a detached JSON decoding of the entire
    # immutable snapshot. Decode once, not once per event (quadratic work).
    source_provenance=batch.authorization.provenance
    public_bindings = source_provenance.get("public_entity_bindings", {})
    proof_receipts=source_provenance.get("events",{})
    profile = batch.profile
    declared = profile.get("continuous_native_admission_r08b")
    if (not isinstance(declared, dict) or set(declared) != {"schema_version", "protocol_sha256", "reference_clock_id"}
            or declared["schema_version"] != 1 or declared["protocol_sha256"] != PROTOCOL_SHA256
            or not isinstance(declared["reference_clock_id"], str) or not declared["reference_clock_id"]):
        raise ValueError("protected r08b source/clock profile required")
    clock = declared["reference_clock_id"]
    mapping = validate_enrollment(profile)
    groups = {};seen = set()
    for source_index, row in enumerate(source):
        metadata = {v["event_id"]: v for v in row.get("native_observations", [])}
        for event in row["events"]:
            event_id = event["event_id"]
            if event_id in seen:raise ValueError("repeated source event cannot create another entity sample")
            seen.add(event_id)
            binding = public_bindings.get(event_id)
            if not isinstance(binding,dict):raise ValueError("protected public entity binding unavailable")
            if binding.get("schema_version") != 1:raise ValueError("unsupported public entity binding")
            entity, session, scope = (binding.get(k) for k in ("public_entity_id", "server_session_id", "target_scope_id"))
            resolved = bool(entity and session and scope and binding.get("quality_tier") != "unresolved_aggregate")
            origin = _time(row["run_start_epoch"])
            occurrence, receipt = _time(event["occurred_s"]), _time(event["received_s"])
            if occurrence > receipt:raise ValueError("receipt before original occurrence")
            proof=proof_receipts.get(event_id)
            if not isinstance(proof,dict):raise ValueError("original per-event raw/proof receipt provenance required")
            raw_epoch=_time(proof.get("raw_first_receipt_epoch"));complete_epoch=_time(proof.get("proof_complete_first_receipt_epoch"))
            if raw_epoch<origin or raw_epoch>complete_epoch or abs(origin+receipt-complete_epoch)>1e-6 or proof.get("reference_clock_id")!=clock:
                raise ValueError("original raw/proof receipt or reference clock binding mismatch")
            index = math.floor(occurrence/float(window_seconds))
            # An unresolved aggregate cannot silently merge different source windows.
            identity = (entity, session, scope) if resolved else (None, None, scope)
            unresolved_source = None if resolved else sha([row["family_id"], row["window_index"]])
            key = (*identity, clock, origin, index, unresolved_source)
            group = groups.setdefault(key, {"events": [], "native_observations": [], "source_indices": set(),
                "source_window_keys": set(), "bindings": [], "resolved": resolved,"raw_receipts":{}})
            group["events"].append(copy.deepcopy(event));group["bindings"].append(binding)
            group["raw_receipts"][event_id]=raw_epoch-origin
            group["source_indices"].add(source_index);group["source_window_keys"].add((row["family_id"], row["window_index"]))
            if event_id in metadata:group["native_observations"].append(copy.deepcopy(metadata[event_id]))
    result = []
    for key, group in groups.items():
        entity, session, scope, clock, origin, index, unresolved_source = key
        events = sorted(group["events"], key=lambda e: (e["occurred_s"], e["received_s"], e["event_id"]))
        bindings = group["bindings"];qualities = {b["quality_tier"] for b in bindings}
        if len({(b.get("public_entity_id"), b.get("server_session_id"), b.get("target_scope_id")) for b in bindings}) != 1:
            group["resolved"] = False
        services = {mapping["service_classes"].get(scope)}
        roles = {_role(mapping, b, origin+e["occurred_s"]) for b, e in zip(bindings, group["events"])}
        role = next(iter(roles)) if len(roles) == 1 else None
        quality = next(iter(qualities)) if len(qualities) == 1 else "mixed_quality"
        multiplicities={b.get("actor_multiplicity","unresolved")for b in bindings}
        multiplicity=next(iter(multiplicities))if len(multiplicities)==1 else"mixed_or_unresolved"
        authclass = "anonymous_session" if quality == "anonymous_session" else "authenticated_session" if group["resolved"] else "unresolved"
        family = "entity-scope:"+sha([entity, session, scope, clock, origin, unresolved_source])
        record = {"family_id": family, "window_index": index, "window_seconds": float(window_seconds),
            "clock_domain": "run_relative", "run_start_epoch": origin, "events": events,
            "native_observations": group["native_observations"],
            "correlation": {"entity_verified": group["resolved"], "identity_verified": bool(group["resolved"]and authclass=="authenticated_session"),
                "ambiguous": not group["resolved"], "basis": "independently_admitted_public_session_scope_r08b"},
            "normalization_counts": {"input": len(events), "accepted": len(events), "rejected": {}}}
        event_ids = [e["event_id"] for e in events]
        asof = max(e["received_s"] for e in events)
        sample_id = sha([PROTOCOL_SHA256, entity, session, scope, clock, origin, float(window_seconds), index,
                         [(e["event_id"], e["occurred_s"], e["received_s"]) for e in events]])
        result.append({"sample_id": sample_id, "family_id": family, "window_index": index,
            "window_seconds": float(window_seconds), "clock_domain": "run_relative", "reference_clock_id": clock,
            "run_start_epoch": origin, "public_entity_id": entity, "server_session_id": session,
            "target_scope_id": scope, "entity_resolved": group["resolved"], "quality_tier": quality,
            "actor_multiplicity": multiplicity,
            "physical_client_agent_proved": False, "model_asof_s": asof, "event_ids": event_ids,
            "raw_first_receipt_s_by_event":group["raw_receipts"],
            "proof_complete_first_receipt_s_by_event":{e["event_id"]:e["received_s"]for e in events},
            "source_indices": sorted(group["source_indices"]), "source_window_keys": [list(k) for k in sorted(group["source_window_keys"])],
            "context": {"service_class": next(iter(services)), "authentication_class": authclass, "business_role": role},
            "coverage": "unobserved", "record": record})
    result.sort(key=lambda r: (r["run_start_epoch"], r["model_asof_s"], r["family_id"], r["window_index"]))
    if sum(len(r["event_ids"]) for r in result) != len(seen):raise ValueError("entity projection lost source events")
    return result


def entity_views(batch, *, window_seconds=2.0):
    """Public label-free projection used identically by runtime and oracle join."""
    return [{**row, "events": copy.deepcopy(row["record"]["events"])}
            for row in prepare_entity_windows(batch, window_seconds=window_seconds)]


def derived_batch(batch, prepared):
    """Rebind only a checked deterministic projection; never admit caller facts."""
    if not prepared:return None
    expected = prepare_entity_windows(batch, window_seconds=prepared[0]["window_seconds"])
    if len(prepared)!=len(expected)or any({k:actual.get(k)for k in original}!=original for actual,original in zip(prepared,expected)):
        raise ValueError("entity projection differs from immutable original source")
    records = [r["record"] for r in prepared]
    identifiers = {e["event_id"] for r in records for e in r["events"]}
    provenance = batch.authorization.provenance
    provenance["derived_entity_projection_r08b"] = {"parent_authorization_sha256": batch.authorization.snapshot_sha256,
        "protocol_sha256": PROTOCOL_SHA256, "sample_ids": [r["sample_id"] for r in prepared]}
    authorization = verified_context_admission(records, batch.profile,
        {k: v for k, v in batch.authorization.assessments_by_event.items() if k in identifiers}, provenance)
    return admit_inputs(records, batch.profile, authorization, batch.native)


class PositiveHistory:
    """Only observed positive facts; horizon expiration is not healthy-idle proof."""
    def __init__(self, policy=None):
        self.policy = copy.deepcopy(load_protocol()["history_policy"] if policy is None else policy)
        self._entities, self._ids = {}, {}

    def observe(self, row):
        key = (row["public_entity_id"], row["server_session_id"], row["target_scope_id"], row["reference_clock_id"], row["run_start_epoch"])
        asof = _time(row["model_asof_s"]);events = row["record"]["events"]
        for event in events:
            if event["received_s"] > asof:raise ValueError("future fact in positive history")
            prior = self._ids.get(event["event_id"])
            if prior is not None and prior != (key, sha(event)):
                raise ValueError("changed bytes or first receipt for existing source event")
        state = self._entities.get(key)
        if state is not None and asof < state["last"]:raise ValueError("positive history received clock went backwards")
        # Idempotent repeated exact views do not double-count; equal-receipt new
        # views are explicitly refused instead of imposing an invented order.
        new = [e for e in events if e["event_id"] not in self._ids]
        if state is not None and asof == state["last"] and new:
            return None, {"status": "refused_equal_receipt_requires_coalescence", "whole_behavior": "unobserved"}
        limit = asof-self.policy["long_horizon_s"]
        for existing in list(self._entities):
            self._entities[existing]["events"] = {i:e for i,e in self._entities[existing]["events"].items() if e["occurred_s"] > limit}
            if not self._entities[existing]["events"] and self._entities[existing]["last"] < limit:del self._entities[existing]
        state = self._entities.get(key, {"events": {}, "last": asof})
        current = {e["event_id"]: e for e in new if e["occurred_s"] > limit}
        total = sum(len(s["events"]) for s in self._entities.values())
        reason = ("max_entities" if key not in self._entities and len(self._entities) >= self.policy["max_entities"] else
                  "max_events_per_entity" if len(state["events"])+len(current) > self.policy["max_events_per_entity"] else
                  "max_total_events" if total+len(current) > self.policy["max_total_events"] else
                  "max_original_event_ids" if len(self._ids)+len(new) > self.policy["max_total_events"] else None)
        if reason:return None, {"status": "refused_capacity", "reason": reason, "whole_behavior": "unobserved"}
        before = dict(state["events"]);values = {}
        for name, horizon in (("short", self.policy["short_horizon_s"]), ("long", self.policy["long_horizon_s"])):
            old = [e for e in before.values() if e["occurred_s"] > asof-horizon]
            added = [e for e in current.values() if e["occurred_s"] > asof-horizon]
            routes = {e["route"] for e in old if e.get("source") in {"http", "waf", "api"} and e.get("route") not in (None, "unknown")}
            targets = {e["target"] for e in old if e.get("target") not in (None, "unknown")}
            nr = {e["route"] for e in added if e.get("source") in {"http", "waf", "api"} and e.get("route") not in (None, "unknown")}
            nt = {e["target"] for e in added if e.get("target") not in (None, "unknown")}
            values.update({name+"_event_count": len(old)+len(added), name+"_prior_event_count": len(old),
                name+"_route_diversity": len(routes|nr), name+"_target_diversity": len(targets|nt),
                name+"_new_route_count": len(nr-routes), name+"_new_target_count": len(nt-targets)})
        gap = asof-state["last"] if key in self._entities else None
        state["events"].update(current);state["last"] = asof;self._entities[key] = state
        for event in new:self._ids[event["event_id"]] = (key, sha(event))
        # Bounded original-id tombstones protect against replay after expiration.
        return values, {"status": "observed_prefix", "whole_behavior": "unobserved", "healthy_idle_proved": False,
            "counts_are_lower_bounds": True, "elapsed_since_previous_s": gap, "unobserved_completeness_reset": False}


def prepare_features(batch, *, window_seconds=2.0, action_admission=None):
    rows = prepare_entity_windows(batch, window_seconds=window_seconds);history = PositiveHistory()
    anchors = defaultdict(int)
    for row in rows:anchors[tuple(row[k] for k in ("public_entity_id","server_session_id","target_scope_id","reference_clock_id","run_start_epoch","model_asof_s"))] += 1
    for row in rows:
        _, legacy = vectorize_records([copy.deepcopy(row["record"])])[0]
        events = row["record"]["events"];n = len(events)
        values = {name: float(legacy[name]) for name in BASE_NAMES}
        values.update(observed_density_per_s=n/window_seconds, train_new_route_fraction=None, train_new_object_fraction=None,
                      inter_event_gap_mean_s=None, inter_event_gap_cv=None)
        # Statistics require the relevant observed sample, not a blanket model gate.
        http_n = sum(e["source"] in {"http", "waf", "api"} for e in events)
        flow_n = sum(e["source"] == "flow" for e in events)
        for name in _ENTROPY:
            support = http_n if name in {"method_entropy_bits", "route_entropy_bits", "status_entropy_bits"} else flow_n if name == "flow_port_entropy_bits" else n
            if support < 3:values[name] = None
        if n >= 3:
            gaps = np.diff(sorted(e["occurred_s"] for e in events));mean = float(gaps.mean())
            values["inter_event_gap_mean_s"] = mean
            values["inter_event_gap_cv"] = float(gaps.std()/mean) if mean > 0 else None
        anchor = tuple(row[k] for k in ("public_entity_id","server_session_id","target_scope_id","reference_clock_id","run_start_epoch","model_asof_s"))
        if anchors[anchor] > 1:
            hist,diagnostics = None,{"status":"refused_equal_receipt_requires_coalescence","whole_behavior":"unobserved"}
        else:hist, diagnostics = history.observe(row) if row["entity_resolved"] else (None, {"status": "unresolved_public_entity"})
        values.update({name: None if hist is None else float(hist[name]) for name in HISTORY_NAMES})
        qualities = {"sparse_n1": float(n == 1), "sparse_n2": float(n == 2), "sparse_n3plus": float(n >= 3),
            "role_available": float(row["context"]["business_role"] is not None),
            "identity_authenticated": float(row["context"]["authentication_class"] == "authenticated_session"),
            "identity_anonymous": float(row["context"]["authentication_class"] == "anonymous_session"), "coverage_unobserved": 1.0}
        times = [e["occurred_s"] for e in events];span = max(times)-min(times)
        row.update(features=values, legacy_features={name: float(legacy[name]) for name in CORPORATE_P2_BASE},
            quality_features=qualities, history_diagnostics=diagnostics, action_features={name: None for name in ACTION_NAMES},
            action_diagnostics={"status": "ledger_not_supplied"},
            diagnostics={"observed_event_count": n, "event_span_s": span,
                "burst_span_density_per_s": n/span if n > 1 and span > 0 else None,
                "density_is_complete_traffic_rate": False, "source_window_keys_preserved": True})
    if action_admission is not None:
        from defender_action_evidence_r08b import AdmittedDefenderActions
        if not isinstance(action_admission, AdmittedDefenderActions):raise ValueError("typed independently admitted defender ledger required")
        # Root-owned typed API is the only action ingress; exact source binding
        # and availability checks belong to that admission, not a trust flag.
        action_values = action_admission.features_for(batch, rows)
        action_source=action_admission.source_provenance
        if len(action_values) != len(rows):raise ValueError("one source-bound action view per entity window required")
        for row, action in zip(rows, action_values):
            if set(action["features"]) != set(ACTION_NAMES):raise ValueError("closed action feature registry required")
            for value in action["features"].values():
                if value is not None:_time(value)
            row["action_features"] = copy.deepcopy(action["features"]);row["action_diagnostics"] = {
                **copy.deepcopy(action["diagnostics"]),"source_provenance":copy.deepcopy(action_source)}
    return rows


def _ctx_key(context, dimensions):return tuple(context.get(n) for n in dimensions)


def feature_names(action=False):
    raw = RAW_NAMES + (ACTION_NAMES if action else ())
    return raw + tuple("available__"+n for n in raw) + tuple("context_deviation__"+n for n in raw) + tuple("deviation_available__"+n for n in raw) + PROFILE_NAMES + QUALITY_NAMES+(ACTION_QUALITY_NAMES if action else())


def _floor(name, protocol):
    floors = protocol["baseline_policy"]["feature_floors"]
    kind = ("fraction" if name in _FRACTION else "entropy_bits" if name in _ENTROPY else
            "duration_s" if name in _DURATION else "observed_rate_per_s" if name == "observed_density_per_s" else "count")
    return floors[kind]


def fit_preprocessing(rows, labels, *, provenance, software_fixture=False, support_override=None):
    """TRAIN-only numeric fitting; caller must separately admit labels/provenance."""
    protocol = load_protocol();rows = list(rows);labels = list(labels)
    if len(rows) != len(labels) or not rows or not isinstance(provenance, dict) or not provenance:
        raise ValueError("nonempty TRAIN rows, independent labels and provenance required")
    if type(software_fixture) is not bool:raise ValueError("explicit fixture type required")
    if any(q is not None and (type(q) is not int or not 0 <= q < 6) for q in labels):raise ValueError("q0-q5 or unknown required")
    if len({r["sample_id"]for r in rows})!=len(rows):raise ValueError("duplicate TRAIN source sample cannot increase normal support")
    if any(q is not None and not r["entity_resolved"]for r,q in zip(rows,labels)):
        raise ValueError("known entity-state label requires matching admitted public unit")
    policy = copy.deepcopy(protocol["baseline_policy"])
    if support_override is not None:
        if not software_fixture:raise ValueError("measured support minima cannot be lowered")
        if set(support_override) != {"min_windows", "min_sessions", "min_campaigns"}:raise ValueError("closed fixture support override required")
        policy.update(support_override)
    names = RAW_NAMES+ACTION_NAMES
    imputation = {}
    for name in names:
        values = [r["features"].get(name, r["action_features"].get(name)) for r in rows]
        available = [v for v in values if v is not None]
        if any(type(v) not in (int, float) or not math.isfinite(v) for v in available):raise ValueError("nonfinite TRAIN feature")
        imputation[name] = {"median": float(np.median(available)) if available else 0.0,
                            "available_train_count": len(available), "all_missing": not bool(available)}
    buckets = {}
    for tier, dimensions in enumerate(HIERARCHY):
        for i, (row, q) in enumerate(zip(rows, labels)):
            if q == 0 and all(row["context"].get(n) is not None for n in dimensions):
                buckets.setdefault((tier, _ctx_key(row["context"], dimensions)), []).append(i)
    profiles = []
    for (tier, key), indices in sorted(buckets.items(), reverse=True):
        support = {"windows": len(indices), "sessions": len({rows[i]["server_session_id"] for i in indices}),
                   "campaigns": len({rows[i]["independent_group"] for i in indices})}
        eligible = all(support[n] >= policy["min_"+n] for n in support)
        stats = {}
        for name in names:
            values = [rows[i]["features"].get(name, rows[i]["action_features"].get(name)) for i in indices]
            values = np.asarray([v for v in values if v is not None], dtype=float)
            if not len(values):stats[name] = None;continue
            median = float(np.median(values));mad = float(np.median(np.abs(values-median))*1.4826)
            iqr = float((np.percentile(values, 75)-np.percentile(values, 25))/1.349)
            parent = next((p for p in sorted(profiles,key=lambda p:p["tier"]) if p["eligible"] and p["tier"] > tier
                and _ctx_key(rows[indices[0]]["context"], HIERARCHY[p["tier"]]) == tuple(p["key"])
                and p["stats"][name] is not None), None)
            candidate, source = (mad, "mad") if mad > 0 else (iqr, "iqr") if iqr > 0 else (parent["stats"][name]["scale"], "parent") if parent else (_floor(name, protocol), "feature_floor")
            stats[name] = {"median": median, "scale": max(candidate, _floor(name, protocol)), "scale_source": source, "available_normal_count": len(values)}
        routes, objects = set(), set();route_windows = object_windows = 0
        for i in indices:
            ev = rows[i]["record"]["events"]
            routes_i = {e["route"] for e in ev if e["source"] in {"http", "waf", "api"} and e.get("route") not in (None, "unknown")}
            objects_i = {e["object_id"] for e in ev if e.get("object_id") not in (None, "unknown")}
            routes.update(sha(v) for v in routes_i);objects.update(sha(v) for v in objects_i)
            route_windows += bool(routes_i);object_windows += bool(objects_i)
        profiles.append({"tier": tier, "key": list(key), "support": support, "eligible": eligible, "stats": stats,
            "known_routes": sorted(routes), "known_objects": sorted(objects), "route_windows": route_windows, "object_windows": object_windows})
    normal = [r["legacy_features"] for r,q in zip(rows, labels) if q == 0]
    legacy = None
    if normal:
        matrix = np.asarray([[r[n] for n in CORPORATE_P2_BASE] for r in normal]);median = np.median(matrix,axis=0)
        legacy = {"median": median.tolist(), "scale": np.maximum(np.median(np.abs(matrix-median),axis=0)*1.4826, 1e-6).tolist()}
    result = {"schema_version": 1, "kind": "train_only_entity_preprocessing_r08b", "protocol_sha256": PROTOCOL_SHA256,
        "software_fixture": software_fixture, "policy": policy, "imputation": imputation, "profiles": profiles,
        "legacy_baseline": legacy, "provenance": copy.deepcopy(provenance), "known_sets_labels": "independently_confirmed_q0_train_only"}
    # Novelty itself has TRAIN-only imputation/profile statistics. Recompute it
    # using the frozen normal inventory, then fit those two numeric columns.
    for profile in result["profiles"]:
        indices = buckets[(profile["tier"], tuple(profile["key"]))]
        for name in ("train_new_route_fraction", "train_new_object_fraction"):
            available = [_novelty(rows[i], profile)[name] for i in indices]
            available = [v for v in available if v is not None]
            if available:profile["stats"][name] = {"median": float(np.median(available)), "scale": _floor(name, protocol), "scale_source": "feature_floor", "available_normal_count": len(available)}
    for name in ("train_new_route_fraction", "train_new_object_fraction"):
        available = []
        for row in rows:
            profile = _select_profile(row, result)
            if profile is not None:
                value = _novelty(row, profile)[name]
                if value is not None:available.append(value)
        result["imputation"][name] = {"median": float(np.median(available)) if available else 0.0,
            "available_train_count": len(available), "all_missing": not bool(available)}
    return result


def validate_preprocessing(artifact, *, allow_software_fixture=False):
    required = {"schema_version", "kind", "protocol_sha256", "software_fixture", "policy", "imputation", "profiles", "legacy_baseline", "provenance", "known_sets_labels"}
    if (not isinstance(artifact, dict) or set(artifact) != required or artifact["schema_version"] != 1
            or artifact["kind"] != "train_only_entity_preprocessing_r08b" or artifact["protocol_sha256"] != PROTOCOL_SHA256
            or type(artifact["software_fixture"]) is not bool or artifact["software_fixture"] and not allow_software_fixture):
        raise ValueError("matching TRAIN-only preprocessing required; fixture cannot be measured")
    if not artifact["software_fixture"] and artifact["policy"] != load_protocol()["baseline_policy"]:
        raise ValueError("normal support policy differs from frozen protocol")
    if set(artifact["imputation"]) != set(RAW_NAMES+ACTION_NAMES) or not artifact["provenance"]:
        raise ValueError("complete numeric preprocessing/provenance required")
    names = set(RAW_NAMES+ACTION_NAMES);keys=set();protocol=load_protocol()
    for name,item in artifact["imputation"].items():
        if (set(item) != {"median","available_train_count","all_missing"} or type(item["median"]) not in (int,float)
                or not math.isfinite(item["median"]) or type(item["available_train_count"]) is not int or item["available_train_count"] < 0
                or type(item["all_missing"]) is not bool or item["all_missing"] != (item["available_train_count"] == 0)):
            raise ValueError("invalid TRAIN-only imputation support")
    if not isinstance(artifact["profiles"],list):raise ValueError("normal profile inventory required")
    for p in artifact["profiles"]:
        required_profile={"tier","key","support","eligible","stats","known_routes","known_objects","route_windows","object_windows"}
        if (set(p) != required_profile or type(p["tier"]) is not int or not 0 <= p["tier"] < 4
                or not isinstance(p["key"],list) or len(p["key"]) != len(HIERARCHY[p["tier"]])
                or any(not isinstance(v,str) or not v for v in p["key"]) or set(p["support"]) != {"windows","sessions","campaigns"}
                or any(type(v) is not int or v < 0 for v in p["support"].values())
                or p["support"]["sessions"] > p["support"]["windows"] or p["support"]["campaigns"] > p["support"]["windows"]
                or type(p["eligible"]) is not bool or p["eligible"] != all(p["support"][n] >= artifact["policy"]["min_"+n] for n in p["support"])
                or set(p["stats"]) != names):raise ValueError("invalid normal profile/support hierarchy")
        key=(p["tier"],tuple(p["key"]))
        if key in keys:raise ValueError("duplicate normal profile")
        keys.add(key)
        for name,stats in p["stats"].items():
            if stats is None:continue
            if (set(stats) != {"median","scale","scale_source","available_normal_count"}
                    or any(type(stats[n]) not in (int,float) or not math.isfinite(stats[n]) for n in ("median","scale"))
                    or stats["scale"] < _floor(name,protocol) or stats["scale_source"] not in {"mad","iqr","parent","feature_floor"}
                    or type(stats["available_normal_count"]) is not int or not 1 <= stats["available_normal_count"] <= p["support"]["windows"]):
                raise ValueError("invalid robust profile scale or availability")
        for field in ("known_routes","known_objects"):
            if not isinstance(p[field],list) or len(p[field]) != len(set(p[field])) or any(not isinstance(v,str) or len(v) != 64 or any(c not in "0123456789abcdef" for c in v) for v in p[field]):
                raise ValueError("hashed frozen TRAIN known-set inventory required")
        if any(type(p[n]) is not int or not 0 <= p[n] <= p["support"]["windows"] for n in ("route_windows","object_windows")):
            raise ValueError("known-set source capability support invalid")
    if not artifact["software_fixture"]:
        for field in ("cohort_index_sha256","source_inventory_sha256","oracle_inventory_sha256"):
            pin=artifact["provenance"].get(field)
            if not isinstance(pin,str) or len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin):raise ValueError("measured preprocessing requires admitted cohort/source/oracle pins")
    legacy=artifact["legacy_baseline"]
    if legacy is not None:
        if set(legacy) != {"median","scale"} or any(not isinstance(legacy[n],list) or len(legacy[n]) != len(CORPORATE_P2_BASE) for n in legacy):
            raise ValueError("complete frozen legacy normal baseline required")
        if any(type(v) not in (int,float) or not math.isfinite(v) for values in legacy.values() for v in values) or any(v < 1e-6 for v in legacy["scale"]):
            raise ValueError("invalid legacy normal scale")
    canonical(artifact)
    return artifact


def _select_profile(row, artifact):
    for tier, dimensions in enumerate(HIERARCHY):
        key = _ctx_key(row["context"], dimensions)
        if any(v is None for v in key):continue
        selected = next((p for p in artifact["profiles"] if p["tier"] == tier and tuple(p["key"]) == key and p["eligible"]), None)
        if selected is not None:return selected
    return None


def _novelty(row, profile):
    events = row["record"]["events"]
    routes = {sha(e["route"]) for e in events if e["source"] in {"http", "waf", "api"} and e.get("route") not in (None, "unknown")}
    objects = {sha(e["object_id"]) for e in events if e.get("object_id") not in (None, "unknown")}
    return {"train_new_route_fraction": len(routes-set(profile["known_routes"]))/len(routes) if routes and profile["route_windows"] else None,
            "train_new_object_fraction": len(objects-set(profile["known_objects"]))/len(objects) if objects and profile["object_windows"] else None}


def transform(rows, artifact, *, action=False, legacy=False, allow_software_fixture=False):
    validate_preprocessing(artifact, allow_software_fixture=allow_software_fixture)
    output = []
    for original in rows:
        row = copy.deepcopy(original);profile = _select_profile(row, artifact);reasons = []
        if not row["entity_resolved"]:reasons.append("public_entity_unresolved")
        if row["context"]["service_class"] is None:reasons.append("service_class_not_enrolled")
        if not legacy and row["history_diagnostics"]["status"].startswith("refused"):reasons.append(row["history_diagnostics"]["status"])
        if legacy:
            values = dict(row["legacy_features"]);baseline = artifact["legacy_baseline"]
            if baseline is None:vector = None;reasons.append("legacy_normal_baseline_unavailable")
            else:
                x = np.asarray([values[n] for n in CORPORATE_P2_BASE]);z = np.minimum(np.abs((x-baseline["median"])/baseline["scale"]),14)
                vector = {**values, "anomaly_score": float(np.sqrt(np.mean(z*z)))}
        else:
            values = {**row["features"], **(row["action_features"] if action else {})}
            if profile is not None:values.update(_novelty(row, profile))
            raw = RAW_NAMES+(ACTION_NAMES if action else ());vector = {};deviations = []
            for name in raw:
                value = values[name];available = value is not None
                vector[name] = float(value) if available else artifact["imputation"][name]["median"]
                vector["available__"+name] = float(available)
                stats = profile["stats"][name] if profile is not None else None
                deviation = min(abs((value-stats["median"])/stats["scale"]),14) if available and stats is not None else None
                vector["context_deviation__"+name] = deviation if deviation is not None else 0.0
                vector["deviation_available__"+name] = float(deviation is not None)
                if deviation is not None:deviations.append(deviation)
            vector.update({"profile_tier_"+str(i): float(profile is not None and profile["tier"] == i) for i in range(4)})
            vector.update(normal_baseline_available=float(profile is not None),
                anomaly_score=float(np.sqrt(np.mean(np.square(deviations)))) if deviations else 0.0,
                anomaly_available=float(bool(deviations)), **row["quality_features"])
            if action:vector["defender_ledger_available"]=float(row["action_diagnostics"].get("ledger_available",False))
            if profile is None:reasons.append("normal_baseline_unavailable")
        if vector is not None and (set(vector) != set(LEGACY_NAMES if legacy else feature_names(action))
                or not all(type(v) in (int,float) and math.isfinite(v) for v in vector.values())):
            raise ValueError("invalid corrected finite feature matrix")
        quality=(row["quality_tier"],None if profile is None else profile["tier"],1 if len(row["event_ids"])==1 else 2 if len(row["event_ids"])==2 else 3)
        if action:quality=quality+(bool(row["action_diagnostics"].get("ledger_available",False)),)
        row.update(model_features=vector, baseline=copy.deepcopy(profile), model_applicable=not reasons,
                   model_reasons=sorted(set(reasons)), quality_stratum=str(quality))
        output.append(row)
    return output
