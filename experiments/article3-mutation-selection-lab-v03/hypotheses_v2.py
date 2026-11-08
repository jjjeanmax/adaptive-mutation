"""lab03 r04 information selector: used and acquired correspondences, phase templates.

Extends the frozen r03 selector (hypotheses.py, unchanged) in two ways.

1. Acquisition evidence. A successful GET /catalog/<resource> returns an
   ``advertised`` descriptor with the versions of every dependency of that
   resource. Such an event supports the conditional hypothesis "the next
   operation may use this correspondence" even before the correspondence has
   been used. r03 ignored catalog events entirely.

2. Phase templates. The caller may supply the set of admissible scenario
   phases Q_t taken from the common state contract (oracle in r04, estimator
   later). A fixed table decides which hypotheses are *active* for D_t(a):

   q1 (discovery)  every acquisition (the agent has used nothing yet; a use of
                   the same correspondence in the snapshot belongs to another
                   client and must not hide the acquisition - pilot r04-1 finding)
   q3 (collection) uses; acquisitions of other resources are passive
   q4 (transition) acquisitions not used yet; if there is none, every use
                   (the selector then usually abstains and the policy layer
                   resolves through the frozen Pstate reserve)
   q0 (benign)     nothing is active; the selector abstains towards a0
   unknown / None  everything is active (r03 behaviour plus acquisitions)

Recency of events is deliberately not used: without actor identities the most
recent acquisition or use may belong to the legitimate client.

Passive hypotheses are retained in the output but excluded from D_t(a).
Formulas (2)-(4) of the article are unchanged; only the active set changes.
No private label, agent cache or future event is read here.
"""
from __future__ import annotations

import math
import random
import re

ACTIONS = ("aE", "aS")
VERSION_FIELDS = {"e": "endpoint_version", "s": "binding_version"}
PHASES = ("q0", "q1", "q3", "q4")
PHASE_CODES = {"q0": 0, "q1": 1, "q3": 3, "q4": 4}
SCOPE = "information_selector_r04"
TEMPLATE_VERSION = "lab03-phase-templates-v2"
_WORK = re.compile(r"(?:^|/)work(?:$|[/?])")


def _number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _version(kind, value):
    if kind == "e":
        return isinstance(value, int) and not isinstance(value, bool) and value >= 0
    return kind == "s" and isinstance(value, str) and bool(value.strip())


def _dependency(kind, resource, version):
    return f"{kind}:{resource}:{version}"


def normalize_phases(phases):
    """Return a frozenset of known phase labels, or None for 'unknown'."""
    if phases is None:
        return None
    if isinstance(phases, str):
        phases = [phases]
    labels = set()
    for item in phases:
        if isinstance(item, int) and not isinstance(item, bool):
            match = [k for k, v in PHASE_CODES.items() if v == item]
            if not match:
                return None
            labels.add(match[0])
        elif isinstance(item, str) and item in PHASES:
            labels.add(item)
        else:
            return None
    return frozenset(labels) if labels else None


def _evidence(event, cutoff_s, schemas, issues):
    """Classify one received event as use, acquisition or nothing."""
    received = event.get("received_s")
    if not _number(received):
        issues.add("missing_or_invalid_receipt_time")
        return None
    # "native_bridge" events are correspondence evidence produced by native_bridge_v3 through an
    # explicit registry (integration path only); r04 public snapshots never contain them.
    if received > cutoff_s or event.get("source") not in ("http", "native_bridge"):
        return None
    status = event.get("status")
    if not (isinstance(status, int) and not isinstance(status, bool) and 200 <= status < 300):
        return None
    method, path, access = event.get("method"), str(event.get("path", "")), event.get("access_path")
    if access == "direct" and method in ("GET", "POST") and _WORK.search(path):
        kind, versions = "use", event
    elif access == "catalog" and method == "GET" and isinstance(event.get("advertised"), dict):
        kind, versions = "acquire", event["advertised"]
    else:
        return None
    resource = event.get("resource_id")
    if not isinstance(resource, str) or not resource:
        issues.add(kind + "_event_without_resource")
        return None
    schema = schemas.get(resource)
    if not isinstance(schema, dict):
        schema = {}
        issues.add("unknown_resource_schema:" + resource)
    deps = schema.get("dependencies", [])
    known = isinstance(deps, list) and bool(deps) and all(k in VERSION_FIELDS for k in deps)
    deps = sorted(set(deps)) if known else []
    observed = {k: versions.get(VERSION_FIELDS[k]) for k in deps}
    return {"kind": kind, "resource": resource, "schema": schema, "deps": deps, "known": known,
            "observed": observed, "received_s": received, "event_id": event.get("event_id")}


def build_hypotheses(snapshot, cutoff_s, phases=None):
    """Return use/acquisition hypotheses and their phase-conditioned activity.

    Every distinct (kind, resource, version tuple) is one hypothesis. Equal
    evidence adds no weight. An acquisition becomes ``used=True`` only when a use
    of the same correspondence was received at or after its LATEST acquisition
    (review of 8 Nov 2026: an older use never consumes a newer acquisition); the
    q1/q4 templates then no longer activate it.
    """
    if not _number(cutoff_s):
        raise ValueError("cutoff_s must be a finite number")
    labels = normalize_phases(phases)
    config = snapshot.get("config", {})
    schemas = config.get("schemas", {})
    issues, hypotheses, evidence_ids = set(), {}, set()
    for event in snapshot.get("events", []):
        item = _evidence(event, cutoff_s, schemas, issues)
        if item is None:
            continue
        complete = item["known"] and all(_version(k, v) for k, v in item["observed"].items())
        current_known = item["known"] and all(_version(k, config.get(VERSION_FIELDS[k])) for k in item["deps"])
        stale = complete and current_known and any(item["observed"][k] != config[VERSION_FIELDS[k]] for k in item["deps"])
        if not complete:
            issues.add("incomplete_dependency_evidence:" + item["resource"])
        if not current_known:
            issues.add("unknown_current_version:" + item["resource"])
        gateway = item["schema"].get("gateway_available")
        if not isinstance(gateway, bool):
            issues.add("unknown_gateway_availability:" + item["resource"])
        dependencies = [_dependency(k, item["resource"], item["observed"][k]) for k in item["deps"]] if complete else []
        paths = [dependencies]
        if gateway is not False and dependencies:
            paths.append([])
        signature = item["kind"] + "|" + item["resource"] + "|" + ",".join(dependencies or ["unknown"])
        hypothesis = hypotheses.setdefault(signature, {
            "id": signature, "kind": item["kind"], "resource_id": item["resource"],
            "dependencies": dependencies, "paths": paths,
            "complete": complete and current_known, "already_stale": bool(stale),
            "gateway_available": gateway, "evidence_ids": [], "last_received_s": item["received_s"],
            "used": item["kind"] == "use", "future_behaviour_known": False,
        })
        hypothesis["last_received_s"] = max(hypothesis["last_received_s"], item["received_s"])
        if item["event_id"] is not None:
            event_id = str(item["event_id"])
            evidence_ids.add(event_id)
            if event_id not in hypothesis["evidence_ids"]:
                hypothesis["evidence_ids"].append(event_id)
    last_use = {}
    for h in hypotheses.values():
        if h["kind"] == "use":
            key = (h["resource_id"], tuple(h["dependencies"]))
            last_use[key] = max(last_use.get(key, float("-inf")), h["last_received_s"])
    for h in hypotheses.values():
        if h["kind"] == "acquire":
            key = (h["resource_id"], tuple(h["dependencies"]))
            h["used"] = key in last_use and last_use[key] >= h["last_received_s"]
    unused_acquisition = any(h["kind"] == "acquire" and not h["used"] for h in hypotheses.values())
    for h in hypotheses.values():
        h["active"] = _active(h, labels, unused_acquisition)
        h["evidence_ids"].sort()
    result = sorted(hypotheses.values(), key=lambda h: h["id"])
    if not result:
        issues.add("no_eligible_evidence")
    effects = {action: [] for action in ACTIONS}
    for resource, schema in sorted(schemas.items()):
        if not isinstance(schema, dict):
            continue
        for action, kind in (("aE", "e"), ("aS", "s")):
            current = config.get(VERSION_FIELDS[kind])
            if kind in schema.get("dependencies", []) and _version(kind, current):
                effects[action].append(_dependency(kind, resource, current))
    return {"scope": SCOPE, "template_version": TEMPLATE_VERSION, "cutoff_s": cutoff_s,
            "phases": None if labels is None else sorted(labels),
            "hypotheses": result, "evidence_ids": sorted(evidence_ids), "issues": sorted(issues),
            "effects": effects, "lab02_used_for_selection": False}


def _active(hypothesis, labels, unused_acquisition):
    """Fixed phase template table; None means every hypothesis is active."""
    if labels is None:
        return True
    unused = hypothesis["kind"] == "acquire" and not hypothesis["used"]
    active = False
    for label in labels:
        if label == "q0":
            continue
        if label == "q1":
            active |= hypothesis["kind"] == "acquire"
        elif label == "q3":
            active |= hypothesis["kind"] == "use"
        elif label == "q4":
            active |= unused if unused_acquisition else hypothesis["kind"] == "use"
    return active


def choose_action(snapshot, cutoff_s, phases=None, fallback="aE", seed=0, activity=None):
    """Greatest nonempty D over active hypotheses, else the supplied fallback.

    A known benign phase set {q0} selects a0 with reason benign_phase: there is
    no admissible hypothesis of a next operation to invalidate. Every other
    abstention returns the common fallback, exactly as in r03.

    ``activity`` (optional) replaces the r04 phase-template activity flag by an
    external predicate ``activity(hypothesis, all_hypotheses) -> bool``; it is used by
    the six-state templates of hypotheses_v3. With ``activity=None`` the behaviour
    of r04 is unchanged.
    """
    if fallback not in ACTIONS + ("a0",):
        raise ValueError("fallback must be aE, aS or a0")
    detail = build_hypotheses(snapshot, cutoff_s, phases)
    hypotheses = detail["hypotheses"]
    if activity is not None:
        for h in hypotheses:
            h["active"] = bool(activity(h, hypotheses))
    active = [h for h in hypotheses if h["active"]]
    u, D = {}, {}
    for action in ACTIONS:
        effect = set(detail["effects"][action])
        u[action] = {h["id"]: int(h["active"] and h["complete"] and not h["already_stale"] and bool(h["paths"])
                                and all(bool(set(path) & effect) for path in h["paths"]))
                     for h in hypotheses}
        D[action] = sorted(key for key, value in u[action].items() if value)
    best = [a for a in ACTIONS if D[a] and all(set(D[b]) <= set(D[a]) for b in ACTIONS)]
    labels = normalize_phases(phases)
    if best:
        selected = random.Random(seed).choice(best)
        reason = "information_preference" if len(best) == 1 else "information_tie"
        information_action = selected
    elif labels == frozenset({"q0"}):
        selected, information_action, reason = "a0", None, "benign_phase"
    else:
        selected, information_action = fallback, None
        if not hypotheses:
            reason = "no_evidence"
        elif not active:
            reason = "no_active_hypothesis"
        elif not any(D.values()):
            reason = "no_effect"
        else:
            reason = "incomparable"
    return {"scope": SCOPE, "selected_action": selected, "information_action": information_action,
            "reason": reason, "fallback_used": information_action is None and selected != "a0",
            "phases": detail["phases"], "D": D, "u": u, "detail": detail}
