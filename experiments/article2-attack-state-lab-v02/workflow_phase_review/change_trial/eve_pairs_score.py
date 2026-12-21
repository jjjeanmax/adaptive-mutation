"""Verify custody and replay pre-release judgments before any use of hidden assignments."""
from collections import Counter
from itertools import product
import json
from pathlib import Path
import sys

from . import eve_pairs as trial, run
from .eve_ownership_score import equal
from ..evaluate import natural, pinned, require


ROOT = Path(__file__).with_name('eve_pairs_measured')
COLLECTOR = 'f6acfc561b4821e2862563bf26feab485ee5e7f1'
INDEX = '2cf1ffd7e3b7a76b223b76fd4a427ea6072c1ac17fcc0ca99782ddc0c96a7a3f'
ROLES = ('q0','q3','q5')
PEERS = ('reader','grant','executor',*trial.ARMS)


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
        if peer in trial.ARMS:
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
        require(len(tx)==3 and row['received_ns']<tx[0][0], 'late after first disclosure')
        obs = row['estimate']
        require(obs['scoped']['valid'] and not obs['foreign']['valid'] and not obs['missing']['valid']
                and obs['missing']['immediate']==obs['scoped']['paired']
                and all(not r['automatic_defender_action_authorized'] for r in obs.values()), 'unsafe input')
        results.append(dict(key=key, label=labels[key], neighbor=previous[key], part=row['part'],
                            latency=row['received_ns']-row['start_ns'], ack=tx[-1][1]-row['start_ns'],
                            wrong=obs['wrong']['immediate'], **obs['scoped']))
    return dict(calls=len(logs['calls']), operations=len(writes)//3, judgments=len(writes),
                parts={str(i):summarize([r for r in results if r['part']==i]) for i in (1,2,3)})


def summarize(results):
    require(len(results)==324, 'wrong denominator')
    require(Counter(r['label'] for r in results)==dict.fromkeys(ROLES,108),'unbalanced trial')
    neighbor = sum(r['key'][2]==2 and r['neighbor']==r['label'] for r in results)
    require(neighbor==54, 'unexpected shortcut')

    def times(name):
        ns = sorted(r[name] for r in results)
        return dict(p95_ns=ns[(95*324-1)//100], max_ns=ns[-1],
                    late=sum(t>trial.s.BUDGET for t in ns))
    return dict(decision=times('latency'), last_ack=times('ack'),
                neighbor_correct=neighbor, neighbor_trials=162, foreign_rejected=len(results),
                summary={method:{role:metric([r for r in results if r['label']==role],method)
                                 for role in ROLES}
                         for method in ('marginal','paired','immediate','cautious','wrong','phases')})


def metric(rows, method):
    n = len(rows)
    correct = sum(r[method]==[r['label']] and r['latency']<=trial.s.BUDGET for r in rows)
    excluded = sum(r['label'] not in r[method] for r in rows)
    return dict(n=n, timely_correct=correct, excluded=excluded, descriptive_pass=(
                5*correct>=4*n and 20*excluded<=n), late=sum(r['latency']>trial.s.BUDGET for r in rows),
                wrong_singleton=sum(len(r[method])==1 and r['label'] not in r[method] for r in rows),
                ambiguous=sum(len(r[method])!=1 for r in rows))


def score():
    return dict(plan=trial.PLAN, collector=COLLECTOR, index_sha256=INDEX, budget_ns=trial.s.BUDGET,
                scope='synthetic single-file three-role diagnostics, no attribution to a real incident',
                modes={mode:replay(mode) for mode in trial.MODES})


if __name__ == '__main__':
    report = score()
    if sys.argv[1:]==['--verify']:
        require(equal(report,run.parse((ROOT/'summary.json').read_bytes())), 'summary changed')
        print('reproduced 3888 paired field observations before all receiver calls')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
