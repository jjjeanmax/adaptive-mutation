"""Shadow-only estimates for a closed cohort of one order and one identified case.

The client authenticates the three feeds and their distinct trust domains.
Snapshot sequence numbers are local to the same committed version stream.
Timestamps are in the observer's clock. Equality of values is NOT provenance.
"""
from bisect import bisect_right
from dataclasses import dataclass

from .evaluate import binding, names, natural, require
from .relation import PHASES
from .task_assignment import valid_digest, verified
from .task_lineage import ORDERS, ANCHORS, AUDIT, DISPATCH
from .task_route_pairs import Snapshot
from .task_secondary import SECONDARY_RESULTS


@dataclass(frozen=True)
class EffectPolicy:
    versions: str
    operands: str
    results: str
    ttl: int


@dataclass(frozen=True)
class Origin:
    call: str
    part: int
    digest: str
    result: tuple
    written: int
    target: str
    entries: tuple


@dataclass(frozen=True)
class Inputs:
    root: str
    write: str
    read: int
    spans: tuple


@dataclass(frozen=True)
class Product:
    root: str
    write: str
    stored: int
    operands: tuple
    weights: tuple
    provenance: Origin


def check_policy(policy, registered, routes):
    from .task_replay import distinct_sources
    require(type(policy) is EffectPolicy and natural(policy.ttl) and policy.ttl > 0,
            "invalid effect source profile")
    feeds = [policy.versions,policy.operands,policy.results]
    require(names(feeds) and distinct_sources([*registered, routes.owner, routes.dispatcher,
                                              routes.consumer, *feeds]), "aliased effect sources")


def coefficients(entries, target, spans, weights):
    """Exact total coefficient of one immutable version under ordered reads.

    Every version is visible on a single contiguous interval. For each
    operand record the earliest and latest feasible version indexes.
    Those indexes are nondecreasing. All uses of target form a single
    (possibly empty) run, so there are at most k*(k+1)/2+1 distinct sums.
    """
    require(type(entries) is tuple and 0<len(entries)<=4096 and names([target]),
            "invalid stream")
    seq,versions = [],[]
    for pair in entries:
        require(type(pair) is tuple and len(pair)==2 and natural(pair[0]) and
                (not seq or pair[0]>seq[-1]), "bad commit sequence")
        seq.append(pair[0])
        versions.append(pair[1])
    require(names(versions) and target in versions, "missing or repeated version")
    q = versions.index(target)
    require(type(spans) is tuple and type(weights) is tuple and
            0<len(spans)==len(weights)<=64 and
            all(type(v) is int and abs(v)<=1_000_000 for v in weights), "invalid arity")
    left,right = [],[]
    for span in spans:
        require(type(span) is tuple and len(span)==2 and all(map(natural,span)) and
                seq[0]<=span[0]<=span[1]<=seq[-1], "snapshot outside attested history")
        left.append(max(span[0], left[-1] if left else seq[0]))
        right.append(span[1])
    for j in range(len(right)-2,-1,-1):
        right[j] = min(right[j],right[j+1])
    states = ({0},set(),set())
    for lo,hi,c in zip(left,right,weights,strict=True):
        require(lo<=hi,"inconsistent order")
        low,high = bisect_right(seq,lo)-1,bisect_right(seq,hi)-1
        before,same,after = states
        states = (before if low<q else set(),
                  {s+c for s in before | same} if low<=q<=high else set(),
                  before | same | after if high>q else set())
    found = set.union(*states)
    require(found, "no feasible ordered reads")
    return tuple(sorted(found))


def _sources(policy, frames, key, token, version, cut, tick, previous):
    roles = policy.versions,policy.operands,policy.results
    require(type(frames) is dict and frames.keys()<=set(roles), "unexpected source")
    payloads=[]
    for src in roles:
        item=frames.get(src)
        if item is None or (type(item) is Snapshot and natural(item.received)
                            and item.received>=tick):
            return None
        require(type(item) is Snapshot and type(item.key) is tuple and item.key==key and
                type(item.token) is str and item.token==token and natural(item.version)
                and item.version==version and natural(item.cut) and item.cut==cut and
                natural(item.received) and max(cut,previous)<=item.received<tick<cut+policy.ttl
                and item.complete is True and type(item.rows) is tuple,"unbound effect")
        payloads.append(item.rows)
    return payloads


def _index(rows, cls):
    require(len(rows)==2 and all(type(r) is cls for r in rows) and
            names([r.root for r in rows]) and names([r.write for r in rows]),"ambiguous outputs")
    return {r.root:r for r in rows}


def _influence(data, service, cut):
    versions,reads,results = data
    require(len(versions)==1 and type(versions[0]) is Origin,"expected one version log")
    origin, = versions
    require(names([origin.call]) and natural(origin.part) and origin.part==1
            and valid_digest(origin.digest) and natural(origin.written),"bad origin")
    ref = origin.call,origin.part
    activity = dict(service.latest[SECONDARY_RESULTS].frame.rows)
    audit = dict(service.latest[AUDIT].frame.rows)
    require(set(activity)==set(audit)=={ref}, "first completed part required")
    _,query,hits,stored,object_id = activity[ref]
    require(origin.digest==(query or stored)==audit[ref][1] and
            type(origin.result) is tuple and origin.result==(hits if query else (object_id,)) and
            audit[ref][0]<=origin.written<=cut, "wrong origin observation")
    orders,anchors,dispatch=(dict(service.latest[k].frame.rows)
                             for k in (ORDERS,ANCHORS,DISPATCH))
    require(len(orders)==len(anchors)==len(dispatch)==1 and orders.keys()==dispatch.keys()
            and not orders.keys() & anchors.keys(), "expected independent roots")
    case, = anchors
    readers,producers = _index(reads,Inputs),_index(results,Product)
    require(readers.keys()==producers.keys()==orders.keys()|anchors.keys(), "wrong cohort")
    require(type(origin.entries) is tuple and 0<len(origin.entries)<=4096 and
            all(type(e) is tuple and len(e)==2 and natural(e[0]) for e in origin.entries),
            "unknown stream extent")
    first,last = origin.entries[0][0],origin.entries[-1][0]
    output = {}
    for root,reader in readers.items():
        product=producers[root]
        require(type(product.provenance) is Origin and product.provenance==origin and
                type(product.provenance.part) is int and type(product.provenance.written) is int
                and all(type(e[0]) is int for e in product.provenance.entries)
                and reader.write==product.write and natural(reader.read) and natural(product.stored)
                and origin.written<=reader.read<=product.stored<=cut and
                type(reader.spans) is tuple and type(product.operands) is tuple
                and len(reader.spans)==len(product.operands)<=64,"wrong result")
        spans=[]
        for a,b in zip(reader.spans,product.operands,strict=True):
            for interval in (a,b):
                require(type(interval) is tuple and len(interval)==2 and
                        all(map(natural,interval)) and first<=interval[0]<=interval[1]<=last,
                        "bad read interval")
            spans.append((max(a[0],b[0]),min(a[1],b[1])))
        output[root] = coefficients(origin.entries,origin.target,tuple(spans),product.weights)
    # The case marker must already exist when its dependent computation starts.
    require(anchors[case][1]<=readers[case].read and
            all(len(service.root_claims.get(root,{}))==1 for root in readers),"conflicting root")
    return output[case]


def inspect(row, base, policy, frames, service, used, previous):
    """Never use a different task's role to assert a phase of this task."""
    result = dict(row, observer_profile="Lab02-version-influence-shadow/1",
                  automatic_defender_action_authorized=False, shadow_effect=True,
                  route_phases=list(row["phases"]), effect_status="not_applicable",
                  effect_coefficients=None)
    if row.get("lineage_status")!="ordered" or not row.get("secondary_mode") or not (
            "q0" in base and set(base)&{"q3","q5"}):
        return result
    claim = row["operation_binding"]
    cut,tick = row["service_cut_ns"],row["tick_ns"]
    key = claim["operation_id"],claim["operation_version"],cut
    status,coeff = "unknown",None
    # One diagnostic attempt at the first part per immutable operation.
    # A later cut cannot replace the original version or the consumer log.
    fresh = key[:2] not in used
    used.add(key[:2])
    try:
        require(fresh and verified(row) and row.get("service_status")=="matched",
                "inactive or repeated operation")
        data = _sources(policy,frames,binding(row,task_bound=True),*key,tick,previous)
        if data is not None:
            coeff = _influence(data,service,cut)
            status = "absent" if coeff==(0,) else "present" if 0 not in coeff else "unknown"
    except (TypeError,KeyError,ValueError):
        status,coeff = "invalid",None
    # Even zero effect proves nothing about later use. Clear the singleton
    # and keep the original ordered estimate separately for comparison.
    result.update(effect_status=status,effect_coefficients=coeff,
                  phases=list(base), context_only_phases=list(PHASES),
                  reason="primary_purpose_not_exclusive", work_evidence_used=True,
                  valid_until_ns=None)
    return result
