"""Shadow check on routed work. A discrepancy is never proof of hostile intent.

The caller supplies authenticated, complete snapshots in the observer's clock.
The policy is the owner's explicit list of permitted (document, version, sink)
triples. A separate snapshot is the actual prepared handoff, before delivery.
Neither establishes future receipt or exclusivity of purpose.
"""
from dataclasses import dataclass

from .evaluate import binding, names, natural, require
from .relation import PHASES
from .task_assignment import verified
from .task_replay import distinct_sources


@dataclass(frozen=True)
class Snapshot:
    key: tuple
    token: str
    version: int
    cut: int
    received: int
    complete: bool
    rows: tuple


@dataclass(frozen=True)
class RoutePolicy:
    owner: str
    dispatcher: str
    consumer: str
    ttl: int


def check_policy(policy, registered):
    require(type(policy) is RoutePolicy and natural(policy.ttl) and policy.ttl > 0,
            "invalid route policy")
    extra = [policy.owner, policy.dispatcher, policy.consumer]
    require(names(extra) and distinct_sources([*registered, *extra]), "duplicate route source")


def _read(frame, key, token, version, cut, tick, ttl, width):
    if frame is None or (type(frame) is Snapshot and natural(frame.received)
                         and frame.received >= tick):
        return None
    require(type(frame) is Snapshot and type(frame.key) is tuple and frame.key == key
            and type(frame.token) is str and frame.token == token
            and natural(frame.version) and frame.version == version
            and natural(frame.cut) and frame.cut == cut and natural(frame.received)
            and cut <= frame.received < tick < cut + ttl and frame.complete is True,
            "invalid or late route frame")
    require(type(frame.rows) is tuple and len(frame.rows) > 0, "missing entries")
    result = {}
    for entry in frame.rows:
        require(type(entry) is tuple and len(entry) == width, "bad record")
        doc, rev, sink = entry[:3]
        require(names([doc]) and natural(rev) and rev > 0 and names([sink])
                and entry[:3] not in result, "invalid or duplicate link")
        if width == 4:
            require(type(entry[3]) is bool, "expected explicit repeat policy")
        if width == 5:
            require(natural(entry[3]) and natural(entry[4]) and entry[4] <= entry[3],
                    "invalid input or output revision")
        result[entry[:3]] = entry[3:]
    return result


def compare(grants, prepared, needs):
    """Report only the observed cut. Missing input never implies a waived check."""
    status = dict(pairs="unknown", marginal="unknown", count="unknown", need="unknown")
    if grants is None or prepared is None:
        return status
    def outcome(ok):
        return "match" if ok else "mismatch"

    allowed_docs = {p[:2] for p in grants}
    allowed_sinks = {p[2] for p in grants}
    status.update(count=outcome(len({p[2] for p in prepared}) == len(allowed_sinks)),
                  marginal=outcome({p[:2] for p in prepared} == allowed_docs and
                                   {p[2] for p in prepared} == allowed_sinks),
                  pairs=outcome(prepared.keys() == grants.keys()))
    if needs is not None and grants.keys() == needs.keys():
        # A previous value from the same revision requires an explicit repeat.
        valid = all(current == key[1] and (previous < current or grants[key][0])
                    for key, (current, previous) in needs.items())
        status["need"] = outcome(valid)
    return status


def guarded(row, base, sources, policy, frames, consumed, previous_tick):
    """Only weaken an ordered q0. Never infer a live incident from misrouting."""
    check_policy(policy, sources)
    result = dict(row, observer_profile="Lab02-routed-work-shadow/1",
                  automatic_defender_action_authorized=False, shadow_routes=True,
                  prior_phases=list(row["phases"]))
    outcome = compare(None, None, None)
    if row.get("lineage_status") != "ordered" or row["phases"] != ["q0"]:
        return dict(result, route_status=outcome, route_reason="not_ordered")
    require(verified(row) and row["reason"] == "corroborated_order"
            and type(base) is tuple and base and base[0] == "q0" and len(base) > 1
            and all(p in PHASES for p in base), "expected service ambiguity")
    claim = row["operation_binding"]
    cut, tick = row["service_cut_ns"], row["tick_ns"]
    issuers = (policy.owner, policy.dispatcher, policy.consumer)
    ident = (claim["operation_id"], claim["operation_version"], cut)
    fresh = ident not in consumed
    consumed.add(ident)
    try:
        require(fresh, "each route cut is single-use")
        require(type(frames) is dict and frames.keys() <= set(issuers), "unknown route source")
        data, invalid = [], False
        # The primary product is named by the task scope and the operation
        # revision. Additional products in a transfer may have other names.
        product = (row["binding"][3], claim["operation_version"])
        for src, width in zip(issuers, (4, 3, 5)):
            try:
                frame = frames.get(src)
                items = _read(frame, binding(row, task_bound=True), claim["operation_id"],
                              claim["operation_version"], cut, tick, policy.ttl, width)
                if items is not None:
                    require(frame.received >= previous_tick, "retroactive route observation")
                    if width != 3:
                        require(any(x[:2] == product for x in items), "wrong primary product")
                data.append(items)
            except (TypeError, ValueError):
                data.append(None)
                invalid = True
        outcome = compare(*data)
        accepted = outcome["pairs"] == outcome["need"] == "match"
        reason = "consistent_at_cut" if accepted else "unresolved_or_inconsistent"
        if invalid:
            reason = "invalid_route_observation"
    except (TypeError, ValueError):
        accepted, reason = False, "invalid_route_observation"
    if accepted:
        result["valid_until_ns"] = min(row["valid_until_ns"], cut + policy.ttl)
    else:
        result.update(phases=list(base), context_only_phases=list(PHASES),
                      reason="ordered_scope_not_confirmed", valid_until_ns=None,
                      work_evidence_used=True)
    return dict(result, route_status=outcome, route_reason=reason)
