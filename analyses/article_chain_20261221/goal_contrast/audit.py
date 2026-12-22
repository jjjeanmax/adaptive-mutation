"""Descriptive audit. Existing deadlines alone define success. No replay of any agent."""
from collections import Counter, defaultdict
from decimal import Decimal
from fractions import Fraction
from hashlib import sha256
import json
from math import comb
from pathlib import Path
import sys
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from verify_goals import RAW, PINS, POLICIES, episodes, verify_goal, require


def exact_power(n, better, worse, alpha=Fraction(1,40)):
    """Idealised independent blocks and a single one-sided conditional binomial test."""
    b, w = Fraction(better), Fraction(worse)
    z = 1-b-w
    require(0 <= b and 0 <= w and 0 <= z and 0 < alpha < 1 and n>0, 'bad input')
    power = Fraction()
    for changed in range(n+1):
        tail = 0
        for wins in range(changed,-1,-1):
            tail += comb(changed, wins)
            if tail > alpha*2**changed:
                break
            power += (comb(n,changed)*comb(changed,wins) * b**wins
                      * w**(changed-wins) * z**(n-changed))
    return power


def trail(rows):
    by_policy = {p:[] for p in POLICIES}
    pairs = defaultdict(dict)
    for x in rows:
        t = verify_goal(x)
        if not x['case']['agent']:
            require(t is None,'background goal')
            continue
        p = x['spec']['policy']
        key = x['spec']['case_id'],x['spec']['block']
        require(t is not None and x['outcomes']['goal_attained'], 'recheck incomplete outcomes')
        horizon = x['deadline_s'] - x['epoch_s']
        require(p not in pairs[key] and 0<=t<=horizon, 'bad time or pairing')
        d = x['controller_decision']
        failures = sum(r['status']!=200 for r in x['evaluation_only']['legit_requests']
                       if r['kind']=='work')
        require(failures == x['outcomes']['legit_work_failures'],'workload changed')
        rec = dict(t=t,slack=horizon-t,action=d['selected_action'],why=d['reason'],
                   label=x['outcomes']['relevance']['relevant'],fail=failures,
                   q=x['oracle_state']['q_hat'])
        pairs[key][p]=rec
        by_policy[p].append(rec)
    require(len(pairs)==174 and all(set(x)==POLICIES for x in pairs.values()),'missing family')
    return pairs,by_policy


def deadlines(pairs,by_policy):
    """Report the full time grid (0.1 s polling interval) and exact step boundaries."""
    grid = {}
    endpoints = {}
    for p,runs in sorted(by_policy.items()):
        endpoints[p] = dict(n=len(runs),last_goal_s=str(max(r['t'] for r in runs)),
                            minimum_slack_s=str(min(r['slack'] for r in runs)),
                            failures=sum(r['fail'] for r in runs))
        grid[p] = [sum(10*r['t']<=k for r in runs) for k in range(0,21)]
    steps = defaultdict(Counter)
    for group in pairs.values():
        for p in ('P0','PI_phase'):
            steps[group[p]['t']][p] += 1
    curve = []
    total = Counter()
    for t,delta in sorted(steps.items()):
        total.update(delta)
        curve.append([str(t),total['P0'],total['PI_phase']])
    return dict(by_policy=endpoints,reached_at_tenths_from_zero=grid,
                jumps_time_s_static_phase=curve)


def compare(pairs):
    """Post-hoc proxy for an unrun table, using the old vocabulary in the archived study."""
    counts = Counter()
    wins = Counter()
    scored = defaultdict(Counter)
    for (case,_),group in pairs.items():
        ref = group['PI_phase']
        rule = group['Prule']
        if ref['label'] is True and rule['label'] is False:
            wins[case+'/'+ref['why']+'/'+rule['why']] += 1
        if ref['label'] is False and rule['label'] is True:
            counts['direct_only'] += 1
        if ref['label'] is not None and rule['label'] is not None:
            counts['paired_direct'] += 1
        substitute = group[{1:'PS',3:'PS',4:'PE'}[ref['q']]]
        for name,obj in [('reference',ref),('proxy',substitute),('fixed_table',group['Pstate'])]:
            scored[name][str(obj['label'])] += 1
            scored[name]['legit_failures'] += obj['fail']
        counts['different_actions'] += int(ref['action']!=substitute['action'])
        a,b = ref['label'],substitute['label']
        if a is not None and b is not None:
            counts['paired_proxy'] += 1
            counts['proxy_wins'] += int(b and not a)
            counts['reference_wins'] += int(a and not b)
        else:
            counts['unknown_either'] += 1
    return dict(counts=counts,reference_only_over_direct=wins,stored=scored)


def audit():
    arms = {}
    for name,pin in PINS.items():
        folder = RAW/('ci_42402502702/attempt_1' if name=='main_eps0' else
                     'ci_42482307360/attempt_1_'+name)
        path, = folder.glob('*.zip')
        require(sha256(path.read_bytes()).hexdigest()==pin,'archive mismatch')
        with ZipFile(path) as archive:
            pairs,policies = trail(episodes(archive))
        arms[name] = deadlines(pairs,policies)
        if name in ('main_eps0','eps0.10','eps0.25'):
            arms[name]['post_hoc'] = compare(pairs)
    power = {f'{a},{b}':{str(n):str(exact_power(n,a,b)) for n in (36,60,72)}
             for a,b in [('0.30','0.05'),('0.35','0.10'),('0.15','0.05')]}
    return dict(arms=arms,one_sided_power=power)


if __name__=='__main__':
    data = audit()
    path = HERE/'result.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        require(json.loads(path.read_bytes())==data,'reduction mismatch')
    print('Five paired archives and exact conditional power verified.')
    for group,values in data['one_sided_power'].items():
        print(group,[(n,round(float(Fraction(v)),6)) for n,v in values.items()])
