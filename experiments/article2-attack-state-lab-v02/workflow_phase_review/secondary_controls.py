"""Additional same-input, same-use controls for the prospective shared-file cohort."""
from collections import Counter, defaultdict

from .task_secondary import RETURN_FIELDS, SECONDARY_RESULTS
from .task_service import REQUEST, RESULT


def use_signature(observer, token, snapshot, remaining):
    """Use raw joins only. No purpose notice, candidate phases, delivery or decision contents.

    The normalized pattern ignores operation IDs, clock values, generated object
    names and hit identifiers. The grouping keys stay in memory at the owner.
    """
    state = observer.services
    if (state is None or not state.secondary or state.conflicts or remaining not in (1,2)
            or observer.register is None or observer.register.latest is None):
        return None
    frames = state.latest
    for kind in (REQUEST,RESULT,RETURN_FIELDS,SECONDARY_RESULTS):
        event = frames.get(kind)
        if (event is None or not event.frame.complete or event.work_token!=token
                or event.start_ns!=snapshot or event.end_ns<=observer.last_tick):
            return None
    calls = frames[REQUEST].frame.rows
    if len(calls)!=1:
        return None
    tx,(src,dst,ch,fields) = calls[0]
    if (fields!=('content',) or ch is not None
            or frames[RESULT].frame.rows!=((tx,(src,dst,None,(observer.key[3],),None)),)):
        return None
    inputs = dict(frames[RETURN_FIELDS].frame.rows)
    outputs = dict(frames[SECONDARY_RESULTS].frame.rows)
    if not inputs.keys()==outputs.keys()=={(tx,i) for i in range(1,4-remaining)}:
        return None
    pattern, fingerprints = [], set()
    prior = observer.register.latest.start_ns
    for i in range(1,4-remaining):
        returned, key, body = inputs[tx,i]
        used, query, hits, stored, oid = outputs[tx,i]
        if not prior<=returned<used:
            return None
        prior = used
        fingerprints.update((key,body))
        if query==key and hits and stored is oid is None:
            action = 'lookup'
        elif stored==body and oid and query is hits is None:
            action = 'storage'
        else:
            return None
        pattern.append((key,body,action))
    return tuple(pattern) if len(fingerprints)==2*len(pattern) else None


def audit_use(controls, comparable, incidents, membership, groups, labels):
    """Keep unknown and unmatched requests visible; never let missing evidence improve a rate."""
    pools = defaultdict(Counter)
    totals, found = Counter(), Counter()
    ordinary = {}
    for (key,tick), sig in incidents.items():
        phase = next(p for start,end,_,p,_ in labels[key] if start<=tick<end)
        totals[phase] += 1
        pattern = controls.uses.get((key,tick))
        if pattern:
            pools[key[3],sig,pattern][phase] += 1
            found[phase] += 1
    for slot,(_,sig) in comparable.items():
        key,tick = slot
        if groups[membership[key]]!='ordinary_control':
            continue
        totals['q0'] += 1
        pattern = controls.uses.get(slot)
        if pattern:
            group = key[3],sig,pattern
            pools[group]['q0'] += 1
            found['q0'] += 1
            ordinary[slot] = group
    # Where two incident labels share one pattern, a single control cannot
    # establish coverage of both. Keep all eligible controls for scoring.
    targets, matched = {}, Counter()
    for group,counts in pools.items():
        present = tuple(p for p in ('q3','q5') if counts[p])
        if not present or not counts['q0']:
            continue
        targets[group] = present
        for p,other in (('q3','q5'),('q5','q3')):
            matched[p] += min(counts[p], max(0,counts['q0']-counts[other]))
    slots = {k:targets[g] for k,g in ordinary.items() if g in targets}
    return slots, dict(patterns_with_ordinary_and_incident=len(targets),
                       ticks={p:dict(total=totals[p], identified=found[p], unavailable=totals[p]-found[p])
                              for p in ('q0','q3','q5')},
                       guaranteed_disjoint_matches={p:matched[p] for p in ('q3','q5')})
