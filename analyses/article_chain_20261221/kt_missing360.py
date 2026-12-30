"""Retrospective independent check of 106. Only aggregates leave the process."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

sys.path.insert(0,str(Path(__file__).absolute().parent))
from kt_pairs355 import source, regular_path
from kt_scope import dependencies, require, KINDS


def select(plan, data):
    if not data:
        return 'empty',plan['lot'][0]
    # The only change in this trial occurs after the decision.
    state = defaultdict(dict)
    for e in sorted(data,key=lambda x:x['at']):
        resource = e['resource']
        state[resource][e['what']] = e
    used = {r:a['use'] for r,a in state.items() if 'use' in a}
    if not used:
        scope = set(state)
    else:
        last = max(used,key=lambda r:(used[r]['at'],r))
        m = used[last]
        pending = {r for r,a in state.items() if 'acquire' in a and
                   a['acquire']['at']>a.get('use',{'at':-1})['at']}
        if last=='B':
            scope = {'B'}
        elif m['k']==m['n'] or any(a.get('acquire',{'at':-1})['at']>m['at'] for a in state.values()):
            scope = pending or set(used)
        else:
            scope = {'A'}
    common = {r:set.intersection(*map(set,plan['paths'][r])) for r in state}
    base = {k:{r for r in scope if k in common[r]} for k in KINDS}
    options = {k for k in KINDS if base[k] and base[k]==set.union(*base.values())}
    options = options or {k for k in KINDS if base[k]}
    stage = 'common' if options else 'primary'
    options = options or {k for r in scope for k in plan['paths'][r][0]}
    return stage, min(options,key=lambda k:(-sum(k in g for g in common.values()),plan['lot'].index(k)))


def audit(folder):
    plans, rows = source(folder)
    seen = set()
    counts = defaultdict(Counter)
    for file in sorted((folder/'test').glob('runs_*.jsonl')):
        regular_path(file)
        with file.open('rb') as f:
            for r in map(json.loads,f):
                if r['rule']!='by_phase' or r['faults']:
                    continue
                b = r['block']
                require(b not in seen,'duplicate block')
                seen.add(b)
                plan = plans[b]
                visible = [e for e in r['journal'] if not e['lost'] and e['at']+e['lag']<=r['moment']]
                require(len(visible)==r['decision']['seen'],'count mismatch')
                marked = [e for e in visible if e['session']==r['marked'] and e['ok']]
                step, choice = select(plan,marked)
                phase = rows[b]['by_phase']
                require(choice==phase[4]==r['decision']['action'],'action mismatch')
                outside = choice not in dependencies(plan)
                group = 'with_address' if 'address' in dependencies(plan) else 'without_address'
                control = rows[b]['none']
                addr = rows[b]['address']
                for z in ('all',step,group,'outside' if outside else 'inside'):
                    counts[z].update(blocks=1,outside=int(outside),phase_on_time=int(phase[0]),
                                     phase_late=phase[2],address_on_time=int(addr[0]),
                                     address_late=addr[2],ordinary=addr[3],control=int(control[0]),
                                     control_late=control[2],changed_vs_control=int(phase[0]!=control[0]))
    require(seen==plans.keys(),'missing blocks')
    return counts


if __name__=='__main__':
    print(json.dumps(audit(Path(sys.argv[1])),sort_keys=True))
