"""Verify custody and replay post-commit judgments before any use of hidden assignments."""
from collections import Counter
from itertools import product
import json
from fractions import Fraction
from . import eve_usage_score as prior
from pathlib import Path
import sys

from . import eve_reuse as trial, run
from .eve_ownership_score import equal
from ..evaluate import natural, pinned, require


ROOT = Path(__file__).with_name('eve_reuse_measured')
COLLECTOR = '6e45143d0d69f4094d0f07b210bf93470b864867'
INDEX = '433b032b775cf8457210a5e4946db7bb10ec9e355d1980179496302b3e8ae673'
ROLES = ('q0','q3','q5')
PEERS = ('reader','grant','consumer')


def replay(mode):
    pins = run.parse(pinned(ROOT/'index.json',INDEX))[mode]
    raws = {k:pinned(ROOT/mode/k,v) for k,v in pins.items()}
    job = run.parse(raws['public.json'])
    seal = run.parse(raws['frozen.json'])
    require(job['mode']==mode and job['plan']==trial.PLAN and job['truth_sha256']==pins['truth.jsonl']
            and seal['pins']=={k:pins[k+'.jsonl'] for k in ('predictions','calls')}, 'seal mismatch')
    logs = {k:[run.parse(line) for line in raws[k+'.jsonl'].splitlines()]
            for k in (*PEERS, 'calls', 'predictions')}
    inputs = {k:iter(rows) for k,rows in logs.items()}
    ticks = iter(t for p in logs['predictions'] for t in (p['tick_ns'],p['issued_ns'],p['received_ns']))
    reads = {}
    seen, writes, stamp, seq, local = set(), {}, 0, Counter(), Counter()

    def mark(ns):
        nonlocal stamp
        require(natural(ns) and stamp<=ns<=seal['frozen_ns'], 'clock error')
        stamp = ns
        return ns

    def call(peer, req):
        row, event = next(inputs['calls']), next(inputs[peer])
        seq[peer] += 1
        nonce = event['nonce']
        require(nonce not in seen and row['peer']==peer and event['seq']==seq[peer]
                and equal(dict(req,nonce=nonce),row['request']) and equal(event,row['reply'])
                and natural(event['local_ns']) and event['local_ns']>=local[peer]
                and all(event[k]==v for k,v in req.items() if k not in ('pairs','active','mode','data','products')),
                'guest log mismatch')
        local[peer] = event['local_ns']
        seen.add(nonce)
        mark(row['sent_ns'])
        mark(row['arrived_ns'])
        if peer=='reader' and event['op']=='deliver':
            require(event['data']==bytes(range((event['parts']-1)*64,event['parts']*64)).hex(),'source differs')
            reads[event['operation'],event['parts']] = row['sent_ns']
        if peer=='consumer':
            unit = event['operation'],event['part']
            writes.setdefault(unit,[]).append((row['sent_ns'],row['arrived_ns']))
        return row

    def save(row):
        require(equal(row,next(inputs['predictions'])), 'changed field decision')

    try:
        trial.perform(job['jobs'], mode, call, lambda:mark(next(ticks)), save)
    except StopIteration:
        raise ValueError('truncated logs') from None
    require(all(next(stream,None) is None for stream in (*inputs.values(),ticks)) and len(writes)==972,
            'extra or missing operation')

    # Only now open hidden assignments. Compare all four roles jointly.
    labels, designs, previous = {}, set(), {}
    for roster, line in zip(job['jobs'],raws['truth.jsonl'].splitlines(),strict=True):
        truth = run.parse(line)
        roles = tuple(truth.pop('bits'))
        require(equal(truth,roster), 'changed roster')
        designs.add(roles)
        for i,v in enumerate(roles):
            key = (roster['session'],roster['tasks'][i%2],1+i//2)
            labels[key] = 'q'+str(v)
            previous[key] = 'q'+str(roles[1-i%2])
    require(designs==set(product((0,3,5),repeat=4)), 'not fully crossed')
    results = []
    for row in logs['predictions']:
        key = tuple(row[k] for k in ('session','task','version'))
        unit = row['operation'],row['part']
        tx = writes[unit]
        gap = reads[row['operation'],row['part']+1] - row['received_ns']
        require(len(tx)==1 and tx[0][1]<row['tick_ns'], 'premature snapshot')
        obs = row['estimate']
        require(obs['observed']['valid'] and all(not obs[k] for k in ('missing','foreign','boundary'))
                and not obs['observed']['automatic_defender_action_authorized'], 'unexpected input')
        results.append(dict(key=key, label=labels[key], neighbor=previous[key], part=row['part'],
                            latency=row['received_ns']-row['start_ns'], gap=gap,
                            before=[obs['before']], after=[obs['observed']['conditional']],
                            phases=obs['observed']['phases'], change=obs['observed']['deviation']))
    audit = {r['operation']:r for r in logs['grant']}
    # Check the held-out outcome of page three from the actual database export.
    last = {}
    for c,line in zip(logs['consumer'],raws['consumer_final.jsonl'].splitlines(),strict=True):
        final = run.parse(line)
        require(all(c[k]==final[k] for k in ('seq','operation','part','task','version','session')),
                'unbound outcomes')
        x,y = (bytes.fromhex(final[k]) for k in ('identifier','value'))
        require(c['fingerprints']==sorted([run.digest(x),run.digest(y)]) and
                int.from_bytes(x,'big')+int.from_bytes(y,'big')==final['total'], 'use mismatch')
        if c['part']==3:
            order = audit[c['operation']]
            a,b = order['pairs'][order['active']]
            key = tuple(c[k] for k in ('session','task','version'))
            raw = bytes(range(128,192))
            last[key] = (x,y)!=(raw[a*16:a*16+4],raw[b*16+12:b*16+16])
    require(len(last)==324, 'missing follow-up')
    primary = [dict(r, later=last[r['key']], additional=r['label']!='q0')
               for r in results if r['part']==2]
    return (dict(calls=len(logs['calls']), operations=len(writes)//3, judgments=len(results),
                 parts={str(i):summarize([r for r in results if r['part']==i]) for i in (1,2)}), primary)


def summarize(rows):
    require(Counter(r['label'] for r in rows)==dict.fromkeys(ROLES,108),'unbalanced trial')
    neighbor = sum(r['key'][2]==2 and r['neighbor']==r['label'] for r in rows)
    require(neighbor==54, 'unexpected shortcut')
    ns = sorted(r['latency'] for r in rows)
    def metric(method, role):
        selected = [dict(r, latency=r['latency'] if r['gap']>0 else trial.s.BUDGET+1)
                    for r in rows if r['label']==role]
        return prior.metric(selected,method)
    return dict(p95_ns=ns[(95*len(ns)-1)//100], max_ns=ns[-1],late=sum(t>trial.s.BUDGET for t in ns),
                min_gap_before_next_request_ns=min(r['gap'] for r in rows),
                before_next_read=sum(r['gap']>0 for r in rows),
                reference_neighbor_correct=neighbor, neighbor_trials=162, each_negative_control_rejected=len(rows),
                summary={method:{role:metric(method,role) for role in ROLES}
                         for method in ('before','after','phases')})


def predict(train, test, field):
    def fit(subset):
        return Fraction(1+sum(r[field] for r in subset),2+len(subset))
    def brier(fn):
        return str(sum((fn(r)-int(r[field]))**2 for r in test)/len(test))
    table = {k:fit([r for r in train if r['change']==k]) for k in ('id','value','none')}
    constant = fit(train)
    return dict(positive=sum(r[field] for r in test), n=len(test),
                table={k:str(v) for k,v in table.items()}, constant=str(constant),
                grouped_brier=brier(lambda r:table[r['change']]), constant_brier=brier(lambda r:constant))


def score():
    data = {mode:replay(mode) for mode in trial.MODES}
    reference = data['separate'][1]
    for report,rows in data.values():
        report['forecasts'] = {field:predict(reference,rows,field) for field in ('later','additional')}
    return dict(plan=trial.PLAN, collector=COLLECTOR, index_sha256=INDEX, budget_ns=trial.s.BUDGET,
                scope='secondary arithmetic on synthetic bytes, no evidence of real incidents',
                modes={mode:pair[0] for mode,pair in data.items()})


if __name__ == '__main__':
    report = score()
    if sys.argv[1:]==['--verify']:
        require(equal(report,run.parse((ROOT/'summary.json').read_bytes())), 'summary changed')
        print('reproduced 1944 causal estimates and scored 972 held-back third-page uses')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
