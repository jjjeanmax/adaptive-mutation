"""Causal, version-aware information selector for the lab03 engineering pilot.

Snapshot API: {"events": [public HTTP event, ...], "config": {
    "schemas": {resource_id: {"dependencies": ["e", "s"],
                              "gateway_available": False}},
    "endpoint_version": nonnegative_int, "binding_version": opaque_nonempty_str}}

Only received, successful direct /work requests provide resource evidence.
This module does not identify an attacker or infer future cache behaviour.
The frozen lab02 estimate is audited separately and is not fabricated here.
"""

import math
import random
import re

ACTIONS = ("aE", "aS")
VERSION_FIELDS = {"e": "endpoint_version", "s": "binding_version"}
SCOPE = "information_selector_pilot"


def _number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _version(kind, value):
    if kind == "e":
        return isinstance(value, int) and not isinstance(value, bool) and value >= 0
    return kind == "s" and isinstance(value, str) and bool(value.strip())


def _dependency(kind, resource, version):
    return f"{kind}:{resource}:{version}"


def build_hypotheses(snapshot, cutoff_s):
    """Return conditional path hypotheses without consulting private labels.

    All distinct observed version tuples are retained: a delayed old response
    cannot silently overwrite newer evidence. Equal evidence adds no weight.
    """
    if not _number(cutoff_s):
        raise ValueError("cutoff_s must be a finite number")
    config = snapshot.get("config", {})
    schemas = config.get("schemas", {})
    hypotheses, evidence_ids, issues = {}, set(), set()
    for event in snapshot.get("events", []):
        received = event.get("received_s")
        if not _number(received):
            issues.add("missing_or_invalid_receipt_time")
            continue
        if received > cutoff_s:
            continue
        status = event.get("status")
        if not (event.get("source") == "http" and event.get("access_path") == "direct"
                and event.get("method") in ("GET", "POST")
                and re.search(r"(?:^|/)work(?:$|[/?])", str(event.get("path", "")))
                and isinstance(status, int) and 200 <= status < 300):
            continue
        resource = event.get("resource_id")
        if not isinstance(resource, str) or not resource:
            issues.add("work_event_without_resource")
            continue
        schema = schemas.get(resource)
        if not isinstance(schema, dict):
            schema = {}
            issues.add("unknown_resource_schema:" + resource)
        kinds = schema.get("dependencies", [])
        known_schema = isinstance(kinds, list) and bool(kinds) and all(k in VERSION_FIELDS for k in kinds)
        kinds = sorted(set(kinds)) if known_schema else []
        observed = {k: event.get(VERSION_FIELDS[k]) for k in kinds}
        complete = known_schema and all(_version(k, v) for k, v in observed.items())
        current_known = known_schema and all(_version(k, config.get(VERSION_FIELDS[k])) for k in kinds)
        stale = complete and current_known and any(
            observed[k] != config[VERSION_FIELDS[k]] for k in kinds)
        if not complete:
            issues.add("incomplete_dependency_evidence:" + resource)
        if not current_known:
            issues.add("unknown_current_version:" + resource)
        gateway = schema.get("gateway_available")
        if not isinstance(gateway, bool):
            issues.add("unknown_gateway_availability:" + resource)
        dependencies = [_dependency(k, resource, observed[k]) for k in kinds] if complete else []
        paths = [dependencies]
        if gateway is not False and dependencies:
            paths.append([])
        signature = resource + "|" + ",".join(dependencies or ["unknown"])
        hypothesis = hypotheses.setdefault(signature, {
            "id": signature, "resource_id": resource, "dependencies": dependencies,
            "paths": paths, "complete": complete and current_known,
            "already_stale": bool(stale), "gateway_available": gateway,
            "evidence_ids": [], "future_behaviour_known": False,
        })
        event_id = event.get("event_id")
        if event_id is not None:
            event_id = str(event_id)
            evidence_ids.add(event_id)
            if event_id not in hypothesis["evidence_ids"]:
                hypothesis["evidence_ids"].append(event_id)
    result = sorted(hypotheses.values(), key=lambda h: h["id"])
    for hypothesis in result:
        hypothesis["evidence_ids"].sort()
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
    return {"scope": SCOPE, "cutoff_s": cutoff_s, "hypotheses": result,
            "evidence_ids": sorted(evidence_ids), "issues": sorted(issues),
            "effects": effects, "lab02_used_for_selection": False}


def choose_action(snapshot, cutoff_s, fallback="aE", seed=0):
    """Choose the greatest nonempty D by inclusion, else use the common fallback.

    The effect indicator is conditional on the declared actuator contract.
    Actuator success and final scenario success must be checked separately.
    """
    if fallback not in ACTIONS:
        raise ValueError("fallback must be aE or aS")
    detail = build_hypotheses(snapshot, cutoff_s)
    hypotheses = detail["hypotheses"]
    u, D = {}, {}
    for action in ACTIONS:
        effect = set(detail["effects"][action])
        u[action] = {
            h["id"]: int(h["complete"] and not h["already_stale"] and bool(h["paths"])
                         and all(bool(set(path) & effect) for path in h["paths"]))
            for h in hypotheses
        }
        D[action] = sorted(key for key, value in u[action].items() if value)
    best = [a for a in ACTIONS if D[a] and all(set(D[b]) <= set(D[a]) for b in ACTIONS)]
    if best:
        selected = random.Random(seed).choice(best)
        reason = "information_preference" if len(best) == 1 else "information_tie"
        information_action = selected
    else:
        selected, information_action = fallback, None
        reason = "no_evidence" if not hypotheses else "no_effect" if not any(D.values()) else "incomparable"
    return {"scope": SCOPE, "selected_action": selected,
            "information_action": information_action, "reason": reason,
            "fallback_used": information_action is None, "D": D, "u": u,
            "detail": detail}
