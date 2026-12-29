"""Audit frozen q0 masks. python -B -I routine328.py ROOT [--write]."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import live327
from stop328 import FULL, PINS, audit, reference, require, source

INPUTS = {
    **PINS,
    'PLAN328.md':'3bd63b4b238ef0d841a075d6fd2ac259fd64e5f84bdb3202552d8a58152ff60a',
    'stops328.json':'a158eb8f555cb3a579e73c9a9e3d9932274afe6b036c7df950cf99a219e94ebf',
    'forecasts322.json':'f23d43806a5e584e40d7c07d1270a71b7989e499591bab307901f7639f37d5ac',
    'forecasts326c.json':'cd7fc8b4e154849b2dd0a873dbf046395ab9ec21c24a76bf9393b6534040bb6c',
    'scores326c.json':'5eaf480161b3a9711d8e2d7185652164a0cf9ed8571e991c07957cb31cc3d2fd',
    'equivalence327.json':'47a7943471073a17170d2a45e6f1c31ccfaaa714f7264350476be4ba30851ee2',
    'records327.zb64':'becd50a247197f26f5cc166a9a682750c55cd8292f235ca1517c6b79b1fcc9e4',
}
ARMS = ('base','complete')


def load(name):
    raw = (HERE / name).read_bytes().replace(b'\r\n', b'\n')
    require(sha256(raw).hexdigest()==INPUTS[name], 'input fingerprint')
    return json.loads(raw) if name.endswith('.json') else None


def labels(rec):
    """Both labels are assigned on the reference side, after sealing predictions."""
    for r, tag in zip(reference(rec), audit.ordering(rec), strict=True):
        primary = r[3]
        ordered = r[4] if tag=='before' else primary
        if r[2]=='legit':
            require(primary==ordered==0, 'routine label')
            group = 'routine'
        elif not primary and ordered:
            require(ordered in (3,5) and rec['truth'][r[7]]['reason']=='agent_stopped',
                    'end boundary')
            group = 'last_q'+str(ordered)
        elif not ordered:
            require(r[8][0]=='registry' and primary in (0,1), 'start boundary')
            group = 'initial_registry'
        else:
            group = None
        yield group,primary,ordered,r


def describe_errors(err, ref, pair):
    before, after = pair
    if all(k & 1 for k in before + after):
        return
    method,status = ref[8][2:4]
    route = ref[8][1].split('/')[1]
    require(route in ('items','handoff','info'), 'unrecognised route')
    name = f'{method} {route} {status}'
    g = err[name]
    g['affected_requests'] += 1
    g['same_tick_return'] += ref[0]==ref[9]
    for arm, masks in zip(ARMS, pair):
        for value in masks:
            answer = ','.join(f'q{i}' for i in range(6) if value & (1<<i))
            g[f'{arm}/{answer}'] += 1


def summarise(columns):
    counts = Counter()
    by_mode = defaultdict(Counter)
    changes = Counter()
    for before, after in columns:
        require(len(before)==len(after)==49, 'mode count')
        for arm, masks in zip(ARMS, (before,after)):
            for mode,m in zip(live327.MODES,masks):
                s = by_mode[arm,mode]
                s.update(n=1, correct=int(m==1), excluded=int(not m&1),
                         uncertain=int(m!=1 and bool(m&1)))
            errors = sum(not m&1 for m in masks)
            counts[arm,'affected'] += errors>0
            counts[arm,'every_mode'] += errors==49
        changes.update(changed_requests=int(before!=after),
                       changed=sum(x!=y for x,y in zip(before,after)),
                       saved=sum(not x&1 and bool(y&1) for x,y in zip(before,after)),
                       new=sum(bool(x&1) and not y&1 for x,y in zip(before,after)))
    report = dict(requests=len(columns), **changes)
    for arm in ARMS:
        modes = [by_mode[arm,m] for m in live327.MODES]
        errors = [s['excluded'] for s in modes]
        correct = [s['correct'] for s in modes]
        s = Counter()
        for row in modes:
            s.update(row)
        report[arm] = dict(s, affected=counts[arm,'affected'], every_mode=counts[arm,'every_mode'],
                           clean=by_mode[arm,'clean'], excluded_min_max=[min(errors),max(errors)],
                           correct_min_max=[min(correct),max(correct)])
    return report


def match(g,ref):
    require(all(g[k]==ref[k] for k in ('n','excluded','correct')), 'aggregate mismatch')


def check(result):
    stop = load('stops328.json')['counts']
    require(result['four']['routine']['requests']==stop['q0_routine']==1464, 'inventory')
    old = load('scores322.json')
    middle = load('scores326c.json')['archive']
    new = load('scores327.json')['arms']
    for view in ('primary','ordered'):
        four = result['four'][view]
        full = result['all'][view]
        require(four['requests']==stop[view+'_q0'], 'q0 request count')
        match(four['base'],old['totals'][view+'/0'])
        match(full['base'],old['archive']['by_phase'][view+'/intake/0'])
        for arm in ARMS:
            match(full[arm],middle[view+'/'+arm]['by_phase'][0])
        for method in live327.NAMES:
            row = new[method]['totals'][view+'/0']
            match(four['complete'],row)
            require(row['excluded']==row['used_excluded'], 'applied mask')


def run(root):
    load('PLAN328.md')
    load('records327.zb64')
    _, times = live327.load()
    old = load('forecasts322.json')['records']
    new = load('forecasts326c.json')['records']
    equivalence = load('equivalence327.json')
    require(equivalence['forecasts']==INPUTS['forecasts326c.json'] and
            equivalence['disagreements']==0, 'archived equivalence')
    require(tuple(live327.FULL)==FULL and len(set(live327.MODES))==49, 'conditions')
    audit.provenance(root)
    groups = defaultdict(lambda: defaultdict(list))
    errors = defaultdict(lambda: defaultdict(Counter))
    counts = Counter()
    for i,rec in enumerate(source.source(root)):
        cohort = 'four' if i in FULL else 'other_eight'
        conditions = []
        for m in live327.MODES:
            key = f'{i}/{m}'
            before = live327.cap.unpack(old.pop(key))[::2]
            bundle = live327.cap.unpack(new.pop(key))
            after = bundle[1::5]
            require(bundle[::5]==before and len(bundle)==5*len(before), 'original forecasts')
            if i in FULL:
                for method in live327.NAMES:
                    rows = times[method].pop((i,m))
                    require(len(after)==len(rows) and all(r[11]==r[12]==v for r,v in zip(rows,after)),
                            '327 issued and applied')
            conditions.append((before,after))
            counts[cohort] += len(before)
        refs = list(labels(rec))
        require(all(len(x)==len(refs) for x,y in conditions), 'alignment')
        for j,(group,primary,ordered,ref) in enumerate(refs):
            if group is None:
                continue
            pair = bytes(x[j] for x,y in conditions), bytes(y[j] for x,y in conditions)
            if group=='routine':
                describe_errors(errors[cohort],ref,pair)
            for key in ('all',cohort):
                g = groups[key]
                g[group].append(pair)
                for label,q in (('primary',primary),('ordered',ordered)):
                    if q==0:
                        g[label].append(pair)
                        if group!='routine':
                            g[label+'_nonroutine'].append(pair)
    require(not old and not new and not any(times.values()), 'remaining input')
    require(sum(counts.values())==equivalence['actions']==298312 and counts['four']==113239,
            'inventory')
    result = {k:{name:summarise(columns) for name,columns in tables.items()}
              for k,tables in groups.items()}
    check(result)
    return dict(archive=source.PUBLIC_SHA, pins=INPUTS, positions=counts,
                modes=len(live327.MODES), cohorts=result, routine_errors=errors)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('root',type=Path)
    cli.add_argument('--write',action='store_true')
    args = cli.parse_args()
    output = HERE / 'routine328.json'
    result = run(args.root)
    blob = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.write:
        output.write_bytes(blob.encode())
    else:
        require(output.read_text(encoding='utf-8')==blob, 'summary mismatch')
    for k in ('four','all'):
        s = result['cohorts'][k]['routine']
        print(k,s['requests'],s['base']['excluded'],s['complete']['excluded'])
