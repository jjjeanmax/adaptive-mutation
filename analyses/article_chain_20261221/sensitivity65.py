"""Oracle experiments on a frozen archive. Never feed an oracle into a prediction."""
from collections import Counter, defaultdict
import gzip
import json

from bound64 import audit64, semantic
from frontier64 import PHASES, maximum, joint, joint_checks, certificate


def load(rows):
    folder = audit64.HERE / 'full'

    def read(name):
        return gzip.decompress((folder / (name + '.gz')).read_bytes())

    header = json.loads(read('plan.json'))
    owners = list(map(json.loads, read('owner.jsonl').splitlines()))
    observed = list(map(json.loads, read('observed.jsonl').splitlines()))
    for n, event in enumerate(observed):
        i = header['lanes'][n]
        idx = 2*n+i
        case, owner = rows[idx], owners[idx]
        snapshot, update = event['input'][i], event['updates'][i]
        audit64.check(case['chosen'] and snapshot['attempt'] == owner['attempt'])
        audit64.check(all(r['attempt'] == snapshot['attempt'] for r in snapshot['events']))
        src = semantic(snapshot)
        fields = tuple(update['message']['columns']) if update else None
        intended = snapshot['accounts'].index(owner['chain'][-1])
        mode = case['current']
        truth = case['truth']
        audit64.check(mode in range(1,6) and truth == ('q0' if src[0] == intended else PHASES[mode]))
        yield (src, fields), intended, mode, truth


def partition(rows, owner, mode):
    groups = defaultdict(Counter)
    for seen, dest, kind, truth in rows:
        groups[seen, dest if owner else None, kind if mode else None][truth] += 1
    return groups


def cell(a,b,i):
    c = [a,0,0,0,0,0]
    c[i] = b
    return tuple(c)


def pure_picks(groups):
    counts = Counter(tuple(g[q] for q in PHASES) for g in groups.values() if len(g)==1)
    return [(c,PHASES[c.index(max(c))],n) for c,n in counts.items()]


def prove(cases):
    early = defaultdict(Counter)
    for (first, _), _, _, truth in cases:
        early[first][truth] += 1
    base = partition(cases, False, False)
    owner = partition(cases, True, False)
    mode = partition(cases, False, True)
    both = partition(cases, True, True)
    _, standard = joint_checks(early,base)
    permitted = pure_picks(owner)
    for i,c in [(1,(0,2,0,2,0,0)),(3,(0,2,0,2,0,0)),(4,(0,0,0,0,2,2)),(5,(0,0,0,0,2,2))]:
        permitted.append((c, PHASES[i], 6))
    with_owner = joint(owner, [0,2,0,2,2,2], permitted)
    picks = pure_picks(mode)
    for i in range(1,6):
        picks.append((cell(2 if i<=3 else 4,2,i),'q0',6))
    picks.append((cell(2,4,4),'q4',15))
    with_mode = joint(mode, [4,2,2,2,4,4], picks)
    ideal = joint(both, [0]*6, pure_picks(both))
    # For q0 the five capacities separate because each non-pure group
    # contains at most one other label. Verify the candidate directly.
    certificate(base,'q0',dict(q1=2,q2=1,q4=7),270)
    certificate(mode,'q0',dict(q1=1,q2=1,q3=1,q4=2,q5=2),324)
    audit64.check(with_mode[1][0]==324)
    output = {}
    for label,groups,result in [('registered',base,standard),('owner',owner,with_owner),
                                ('handling',mode,with_mode),('both',both,ideal)]:
        individual = [result[1][0]]+[maximum(groups,q) for q in PHASES[1:]]
        output[label] = dict(groups=len(groups), unrestricted=sum(max(g.values()) for g in groups.values()),
                             joint=result[0], witness=result[1], excluded=result[2], separate=individual)
    return output


def delivery(rows):
    results = defaultdict(Counter)
    for r in rows:
        if not r['chosen']:
            continue
        a = r['judged']['portable']
        bucket = ('missing' if not r['delivered'] else
                  'before_commit' if a['before_commit'] else 'during_commit' if a['delivered'] else 'late')
        results[r['truth']][bucket] += 1
        results[r['truth']]['previous_in_time'] += int(r['judged']['strict']['delivered'])
    return results


def lost(cases):
    """Grant perfect owner and handling when present, no handling when the update was lost."""
    missing = [r for r in cases if r[0][1] is None]
    observed = [r for r in cases if r[0][1] is not None]
    audit64.check(len(missing)==450 and len(observed)==1350)
    groups = partition(missing,True,False)
    hist = Counter(tuple(c[q] for q in PHASES) for c in groups.values())
    audit64.check(hist==Counter({(0,2,2,2,2,2):30, (10,0,0,0,0,0):15}))
    # Optimistically grant the entire correct state on all delivered messages,
    # even late ones, plus q0 on all unambiguous owner matches.
    correct = Counter(r[-1] for r in observed)
    correct['q0'] += 150
    n = Counter(r[-1] for r in cases)
    audit64.check([correct[q] for q in PHASES]==[600,180,180,180,180,180])
    audit64.check([n[q] for q in PHASES]==[600,240,240,240,240,240])
    # Each mixed cell committed to a single q1..q5 yields two correct
    # responses, spending two exclusions in each of four other labels.
    # Alternative answers with multiple labels are dominated by all labels.
    per_class_budget = 240//20
    cap = 5*per_class_budget//8
    audit64.check(cap==7)
    witness = [2,2,1,1,1]
    audit64.check(sum(witness)==cap and all(2*(cap-x)<=per_class_budget for x in witness))
    # Independent state search over the number of groups assigned to each
    # label. At most six cells may be assigned to any one label, since
    # this spends the full budget of each of the four other labels.
    from itertools import product
    feasible = [v for v in product(range(7),repeat=5)
                if sum(v)<=30 and all(2*(sum(v)-k)<=per_class_budget for k in v)]
    audit64.check(max(map(sum,feasible))==cap and max(map(min,feasible))==1)
    audit64.check(all(max(v[i] for v in feasible)==6 for i in range(5)))
    # A backup that covers a whole input cell recovers two per label.
    # Reoptimise guesses on the remaining cells after entire cells return.
    uniform = min(r for r in range(31)
                  if any(sum(v)+r<=30 and 180+2*r+2*min(v)>=192 for v in feasible))
    audit64.check(uniform==5)
    return dict(correct_before_missing_guesses=sum(correct.values()),
                recovered_complete_cells=uniform, recovered_tasks=10*uniform,
                individual=180+2*6, all_classes_required=192,
                joint=sum(correct.values())+2*cap, best_min_per_incident_class=180+2,
                added_hits=[2*x for x in witness], excluded=[2*(cap-x) for x in witness])


def individual_repairs():
    """Best possible selective rescue even if the subset can depend on truth.

    A revealed record has the correct label. Every unrevealed record still
    uses the original group answer. No extra inference from arrival timing.
    """
    # g original groups get singletons. x of them choose one specified
    # label. Recovering a job outside those x cells can simultaneously
    # remove a wrong exclusion and add a success. The cheapest possible
    # rescue does so whenever an exclusion has to be removed.
    best = 300
    for g in range(31):
        dp = {0:0}
        for _ in range(5):
            step = {}
            for used,n in dp.items():
                for x in range(g-used+1):
                    cost = max(0,12-2*x,2*(g-x)-12)
                    step[used+x] = min(step.get(used+x,301),n+cost)
            dp = step
        # Sum over the five labels gives both lower bounds independently.
        audit64.check(dp[g] >= max(60-2*g,8*g-60))
        best = min(best,dp[g])
    audit64.check(best==36)
    # Exhibit an assignment on 30 groups of two tasks per label.
    choices = [0,0,0,1,1,1,2,2,3,3,4,4]+[None]*18
    hits,errors,rescued = [180]*5,[0]*5,[0]*5
    for chosen in choices:
        for j in range(5):
            if chosen == j:
                hits[j] += 2
            elif chosen is not None:
                if errors[j]<12:
                    errors[j] += 2
                else:
                    rescued[j] += 2
                    hits[j] += 2
    audit64.check(hits==[192]*5 and errors==[12]*5 and sum(rescued)==best)
    return rescued


def report():
    rows = audit64.replay('full')
    cases = list(load(rows))
    by_condition = prove(cases)
    ceilings = [(v['unrestricted'],v['joint']) for v in by_condition.values()]
    audit64.check(ceilings==[(870,360),(1080,768),(1500,1224),(1800,1800)])
    times = delivery(rows)
    audit64.check(sum(v['previous_in_time'] for v in times.values())==1800)
    audit64.check([sum(v[k] for v in times.values()) for k in
                   ('before_commit','during_commit','late','missing')]==[1188,14,148,450])
    # Only the simple rule with no guessing: q0 at the early cut, the
    # handling on a timely update. No extra inference on elapsed time.
    for q in PHASES:
        t = times[q]
        t['owner_plus_handling_in_time'] = (600 if q=='q0' else t['before_commit']+t['during_commit'])
        t['shortfall'] = max(0,(480 if q=='q0' else 192)-t['owner_plus_handling_in_time'])
    audit64.check([times[q]['owner_plus_handling_in_time'] for q in PHASES]==[600,159,162,162,158,157])
    audit64.check([times[q]['before_commit'] for q in PHASES]==[400,158,157,160,157,156])
    audit64.check(all(times[q]['previous_in_time']==240 and times[q]['missing']==60 for q in PHASES[1:]))
    audit64.check(times['q0']['previous_in_time']==600 and times['q0']['missing']==150)
    audit64.check(sum(r['shortfall'] for r in times.values())==162)
    audit64.check(960-sum(times[q]['before_commit'] for q in PHASES[1:])==172)
    return dict(ideal_observations=by_condition, missed_updates=lost(cases), replay_timing=times,
                oracle_selective_rescue=individual_repairs())


if __name__ == '__main__':
    print(json.dumps(report(),sort_keys=True,indent=2))
