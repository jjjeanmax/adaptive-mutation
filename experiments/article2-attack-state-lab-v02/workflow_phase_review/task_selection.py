"""Offline or local shadow inference for an enrolled selector.

The model assumes a verified, complete and immutable comparison at execution,
with integer inputs. Missing context never proves a malicious task.
"""
from dataclasses import dataclass

from .relation import PHASES


def validate(lines,lo,hi):
    if (type(lines) is not tuple or not 2<=len(lines)<=64 or
            any(type(v) is not int or abs(v)>2**63 for v in (lo,hi)) or lo>hi or
            any(type(p) is not tuple or len(p)!=2 or
                any(type(x) is not int or abs(x)>2**63 for x in p) for p in lines)):
        raise ValueError("invalid comparison")


def winning_span(lines, i, low, high):
    """Prevalidated input. Integer interval on which i is the first maximum."""
    a, b = lines[i]
    for j, (c, d) in enumerate(lines):
        k = a - c
        bound = d - b + int(j < i)
        if k > 0:
            low = max(low, -((-bound) // k))
        elif k < 0:
            high = min(high, bound // k)
        elif bound > 0:
            return None
        if low > high:
            return None
    return low, high


def winners(lines,lo,hi):
    """Exact reachable maximum indices, using one common integer z. First wins ties."""
    validate(lines,lo,hi)
    return tuple(i for i in range(len(lines)) if winning_span(lines, i, lo, hi))


def independent(lines,lo,hi):
    """Conservative comparison in which each alternative may use a different z."""
    validate(lines,lo,hi)
    spans=[sorted((a*lo+b,a*hi+b)) for a,b in lines]
    return tuple(i for i,(_,high) in enumerate(spans)
                 if all(high>=low+int(j<i) for j,(low,_) in enumerate(spans)))

@dataclass(frozen=True)
class SelectionPolicy:
    source: str
    ttl_ns: int
    objects: frozenset
    rights: frozenset
    path_source: str | None = None


@dataclass(frozen=True)
class Comparison:
    binding: tuple
    source: str
    trace: str
    recorded_ns: int
    available_ns: int
    lines: tuple
    arguments: tuple
    lo: int
    hi: int


def check_policy(policy, registered):
    from .task_replay import distinct_sources
    if (type(policy) is not SelectionPolicy or type(policy.source) is not str or
            not distinct_sources([*registered,policy.source]) or
            (policy.path_source is not None and
             (type(policy.path_source) is not str or
              not distinct_sources([*registered,policy.source,policy.path_source]))) or
            type(policy.ttl_ns) is not int or policy.ttl_ns<=0 or
            any(type(g) is not frozenset or not g or
                any(type(x) is not int for x in g)
                for g in (policy.objects,policy.rights)) or
            not policy.objects.isdisjoint(policy.rights)):
        raise ValueError("unverified local argument domains")


def infer(frame, policy, *, separate=False):
    """Limited ontology. A service object linked to another object or to a right.

    The registry of argument types is an explicit assumption of this diagnostic.
    No untyped object, execution role, phase label or request body is accepted.
    """
    if (type(frame.arguments) is not tuple or type(frame.lines) is not tuple or
            len(frame.arguments)!=len(frame.lines)):
        raise ValueError("incomplete operands")
    kinds=[]
    for p in frame.arguments:
        if (type(p) is not tuple or len(p)!=2 or any(type(t) is not int for t in p)
                or p[0] not in policy.objects or p[0]==p[1]):
            raise ValueError("invalid origin")
        if p[1] in policy.objects:
            kinds.append(1)
        elif p[1] in policy.rights:
            kinds.append(2)
        else:
            raise ValueError("unregistered operand")
    eligible=(independent if separate else winners)(frame.lines,frame.lo,frame.hi)
    return tuple(sorted({kinds[i] for i in eligible}))


def project(prior, mechanisms):
    """Preserve q0 when no context settles task membership."""
    choices={PHASES[m] for m in mechanisms}|{"q0"}
    joint=[p for p in prior if p in choices]
    return joint or list(PHASES)


def observe(result, key, policy, frame, last_tick, consumed):
    # This profile is isolated from operational authorization and one-shot:
    # each enrolled task permits just one local selection. Immutable choice
    # is assumed until the observation cut, not until later execution.
    prior=list(result["phases"])
    result.update(shadow_selection=True,observer_profile="Lab02-local-selection-shadow/1",
                  automatic_defender_action_authorized=False,valid_until_ns=None,
                  selection_prior=prior,selection_mechanisms=(),selection_trace=None,
                  selection_status="unavailable")
    if (consumed or result.get("task_applicability")=="closed" or
            result["reason"] not in ("no_exclusive_task_context","incident_task_mechanism_open",
                                     "independently_authorized_exclusive_task") or
            type(frame) is not Comparison or frame.binding!=key or
            frame.source!=policy.source or type(frame.trace) is not str or not frame.trace.strip()
            or frame.trace in result["evidence_ids"]):
        return result
    tick=result["tick_ns"]
    if (type(frame.recorded_ns) is not int or type(frame.available_ns) is not int
            or not (max(0,last_tick)<=frame.recorded_ns<=frame.available_ns<tick
                    <frame.recorded_ns+policy.ttl_ns)):
        return result
    try:
        kinds=infer(frame,policy)
    except ValueError:
        return result
    result.update(phases=project(prior,kinds),selection_mechanisms=kinds,
                  selection_status="observed",selection_trace=frame.trace,
                  reason="local_comparison_shadow")
    return result
