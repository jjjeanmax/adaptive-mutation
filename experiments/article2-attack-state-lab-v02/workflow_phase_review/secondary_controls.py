"""Additional same-input, same-use controls for the prospective shared-file cohort."""
from collections import Counter, defaultdict

from . import task_lineage
from .task_secondary import RETURN_FIELDS, SECONDARY_RESULTS
from .task_service import REQUEST, RESULT, return_conflicts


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
    kinds = (REQUEST,RESULT,RETURN_FIELDS,SECONDARY_RESULTS)
    if state.linked:
        # A reported use alone cannot establish equivalence in the linked cohort.
        registration = observer.register.latest.registration
        if registration.token != token or registration.version in state.uncertain_versions:
            return None
        kinds += (task_lineage.AUDIT,)
    for kind in kinds:
        event = frames.get(kind)
        if (event is None or not event.frame.complete or event.work_token!=token
                or event.start_ns!=snapshot or event.end_ns<=observer.last_tick):
            return None
        if state.linked and (event.execution_version != registration.version
                             or event.binding != observer.key[:5] or event.available_ns >= observer.last_tick):
            return None
    if state.linked and not task_lineage.corroborated(frames):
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
    if state.linked and return_conflicts(observer.queue, token, prior, inputs):
        return None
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
    # A single snapshot can cover several ticks. Show the unit counts on
    # common support without treating any of these units as independent.
    units = {p:dict(tasks=set(), operations=set(), snapshots=set()) for p in ('q0','q3','q5')}
    for key, samples in controls.samples.items():
        for tick, snapshot, operation, signature in samples:
            slot = key, tick
            if slot in slots:
                phase = 'q0'
            elif slot in incidents and (key[3],signature,controls.uses.get(slot)) in targets:
                phase = next(p for start,end,_,p,_ in labels[key] if start<=tick<end)
            else:
                continue
            units[phase]['tasks'].add(key)
            units[phase]['operations'].add(operation)
            units[phase]['snapshots'].add((operation,snapshot))
    return slots, dict(patterns_with_ordinary_and_incident=len(targets),
                       common_support_units={p:{k:len(s) for k,s in cell.items()} for p,cell in units.items()},
                       ticks={p:dict(total=totals[p], identified=found[p], unavailable=totals[p]-found[p])
                              for p in ('q0','q3','q5')},
                       guaranteed_disjoint_matches={p:matched[p] for p in ('q3','q5')})
