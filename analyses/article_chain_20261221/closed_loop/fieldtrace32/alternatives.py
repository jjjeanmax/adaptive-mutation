"""Post-hoc diagnostics. No completion or delivery time is credited here."""
from collections import Counter, defaultdict
from copy import deepcopy

from audit import INDEX, archive, verify
from adapter import AGE, BASE, PHASES, predict
from workflow_phase_review.task_field_trace import describe, locate, allowed, coordinate

def response_basis(info,row,tick):
    """The measured service table, without amplitudes, IDs, elapsed time or condition."""
    table = describe(info['reply'])
    values,effects = locate(table,row)
    candidates = [m for m in values if not effects or m in effects]
    slots = []
    for name in ('order','recipient'):
        doc = row[name]
        slot = allowed([(name,doc)],coordinate(info,row),info['begin']+AGE,row['sent'],
                       info['cut'],tick)
        slots.append('missing' if doc is None else 'foreign' if slot is None else slot)
    pattern = tuple(None if z is None else int(z!=row['draft']) for z in row['probes'])
    key = (tuple(values),tuple(effects),tuple(slots),pattern)
    # A weaker response can only be used in the loss arm when all
    # surviving interventions agree and the unperturbed product is unique.
    replacement = None
    if (len(candidates)==1 and len(values)==1 and not effects and None in pattern
            and all(s in (0,1) for s in slots) and slots[0]==slots[1]):
        slot,q = candidates[0]
        index, = [j for j,t in enumerate(table) if t[:2]==(slot,q)]
        if all(z is None or z==(table[j][3] if j==index else row['draft'])
               for j,z in enumerate(row['probes'])):
            replacement = 'q0' if slot==slots[0] else q
    return key,replacement


def compare(root):
    pairs,*tables = archive(root)
    seen = set()
    groups = defaultdict(Counter)
    changes,flips,current = Counter(),Counter(),Counter()
    for pair in pairs:
        spec,log,_,_ = pair
        results = verify(*pair,*tables,seen)
        info = log['info']
        tick = log['tick']
        for pos,(row,r) in enumerate(zip(info['rows'],results)):
            key,alt = response_basis(info,row,tick)
            groups[key][r['role']] += 1
            q = r['answers']['dual']
            if alt is not None:
                changes['extra'] += len(q)>1
                changes['correct'] += r['role']==alt
                changes['excluded'] += r['role']!=alt
            # For these three arms the online messages have the same schema.
            # Invert both source documents without changing any service observation.
            if spec[1] in ('intact','common','switch'):
                other = deepcopy(info)
                for name in ('order','recipient'):
                    other['rows'][pos][name]['slot'] ^= 1
                dual = predict(other,tick,AGE)[pos]['dual']
                flips['tested'] += 1
                flips['different'] += len(q)==len(dual)==1 and q!=dual
                current[spec[1]] += q==[r['original']]
    # A correct q0 singleton costs one exclusion for each nonzero role
    # present in that group. Optimise the q0 count under the five budgets.
    choices = defaultdict(list)
    pure = 0
    for counts in groups.values():
        if not counts['q0']:
            continue
        if len(counts)==1:
            pure += counts['q0']
        else:
            phase, = set(counts)-{'q0'}
            choices[phase].append((counts[phase],counts['q0']))
    bonuses = []
    for phase in PHASES[1:]:
        limit = sum(c[phase] for c in groups.values())//20
        best = [0]*(limit+1)
        for cost,gain in choices[phase]:
            for n in range(limit,cost-1,-1):
                best[n]=max(best[n],best[n-cost]+gain)
        bonuses.append(best[-1])
    return dict(n=sum(c.total() for c in groups.values()),groups=len(groups),
                mixed=sum(len(c)>1 for c in groups.values()),
                ceiling=sum(max(c.values()) for c in groups.values()),
                ordinary=pure+sum(bonuses),pure=pure,bonus=bonuses,
                loss=dict(changes),flips=dict(flips),current=dict(current))


if __name__=='__main__':
    for node in INDEX:
        print(node,compare(BASE/node))
