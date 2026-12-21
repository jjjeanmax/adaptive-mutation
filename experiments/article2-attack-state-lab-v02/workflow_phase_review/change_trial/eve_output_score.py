"""Audit clocks, all 4 live branches, custody and task-level uncertainty."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

from . import eve_output_policy as trial, run
from .eve_blind_score import equal, metric
from .eve_product_score import join
from .eve_serial_score import summary
from ..evaluate import natural, pinned, require


ROOT = Path(__file__).with_name('eve_recipient_measured')
COLLECTOR = 'b3448cbb743df62ee998fcfa301f239eeaf8114c'
INDEX = 'f1dd21f1c1503e6b308f0c8df46fdba56fccb94d467a1e0302b55e20a168c683'
METHODS = ('count','immediate','cautious','phases')


def load(block):
    pins = run.parse(pinned(ROOT/'index.json',INDEX))[block]
    data = {}
    for name,pin in pins.items():
        raw = pinned(ROOT/block/name,pin)
        data[name.split('.')[0]] = (run.parse(raw) if name.endswith('.json')
                                    else [run.parse(s) for s in raw.splitlines()])
    require(data['public']['truth_sha256']==pins['truth.jsonl'] and
            data['frozen']['pins']=={k:pins[k+'.jsonl'] for k in ('grants','calls','predictions')},
            'seal mismatch')
    return data


def replay(data, config):
    public = data['public']
    require(public['plan']==trial.PLAN and equal(public['config'],list(config))
            and public['domain'].startswith(('QPC/','CLOCK_MONOTONIC/')), 'plan mismatch')
    names = ('reader','source',*trial.ARMS,'calls','grants','predictions')
    streams = {k:iter(data[k]) for k in names}
    ticks = iter(t for p in data['predictions'] for t in (p['tick_ns'],p['issued_ns'],p['received_ns']))
    stamp, seq, used, ends = 0, Counter(), set(), {}
    files = {arm:defaultdict(dict) for arm in trial.ARMS}

    def mark(ns):
        nonlocal stamp
        require(natural(ns) and stamp<=ns<=data['frozen']['frozen_ns'], 'invalid local clock')
        stamp = ns
        return ns

    def register(identity,w,mirror):
        grant = next(streams['grants'])
        ids = {grant[k] for k in ('primary','second','slot','operation')}
        require(len(ids)==4 and used.isdisjoint(ids) and
                equal(grant,dict(identity,width=w,mirror=mirror,primary=grant['primary'],
                                 second=grant['second'],slot=grant['slot'],
                                 registered_ns=mark(grant['registered_ns']))), 'registration differs')
        used.update(ids)
        return grant

    def call(peer,req):
        row, event = next(streams['calls']), next(streams[peer])
        seq[peer] += 1
        nonce = event['nonce']
        require(nonce not in used and row['peer']==peer and event['seq']==seq[peer]
                and equal(dict(req,nonce=nonce),row['request']) and equal(event,row['reply'])
                and trial.echo(peer,row['request'],event), 'guest log mismatch')
        used.add(nonce)
        mark(row['sent_ns'])
        mark(row['arrived_ns'])
        if peer=='reader' and event['op']=='deliver' and event['parts']==3:
            ends[event['operation']] = row['sent_ns']
        if peer in files:
            parts = files[peer][event['operation']]
            for addr,value in event['products']:
                parts[addr] = parts.get(addr,'')+value
        return row

    def save(p):
        require(equal(p,next(streams['predictions'])), 'changed prediction')

    try:
        trial.perform(public['jobs'],config,call,register,lambda:mark(next(ticks)),save)
    except StopIteration:
        raise ValueError('incomplete log') from None
    eof = object()
    require(all(next(s,eof) is eof for s in (*streams.values(),ticks)) and len(ends)==324,'extra rows')
    rows = []
    for p,g in zip(data['predictions'],data['grants'],strict=True):
        op = p['operation']
        require(g['operation']==op and p['received_ns']<ends[op], 'late forecast')
        delay = p['received_ns']-p['start_ns']
        rows.append(dict(**p,**p['estimate'],width=g['width'],mirror=g['mirror'],mode=config[2],
                         ns=delay,in_time=delay<=trial.s.BUDGET))
    for arm in trial.ARMS:
        for record,g in zip(data[arm+'_final'],data['grants'],strict=True):
            ids = {k:g[k] for k in (*trial.blind.SCOPE,'slot')}
            expected = [[a,v] for a,v in sorted(files[arm].pop(g['operation']).items())]
            require(equal(record,dict(ids,products=expected)), 'file reconstruction changed')
        require(not files[arm], 'remaining file')
    return rows


def summarize(rows):
    by_role = {k:[r for r in rows if r['label']==k] for k in ('q0','q3','q5')}
    return dict(n=len(rows),delay=summary([r['ns'] for r in rows]),
                compute_serialize=summary([r['issued_ns']-r['tick_ns'] for r in rows]),
                late=sum(not r['in_time'] for r in rows),invalid=sum(not r['valid'] for r in rows),
                methods={m:metric(rows,m) for m in METHODS},
                roles={k:{m:metric(rr,m) for m in METHODS} for k,rr in by_role.items()},
                immediate_q0={k:sum(r['immediate']==['q0'] for r in rr) for k,rr in by_role.items()})


def score():
    blocks, samples, total, outcomes = {}, [], 0, {}
    for letter, config in trial.BLOCKS.items():
        data = load(letter)
        total += len(data['calls'])
        rows = replay(data,config)
        join(rows,data['public']['jobs'],data['truth'])
        blocks[letter] = dict(config=list(config),**summarize(rows))
        samples.extend(rows)
        # Exact byte equality at the second endpoint. Different from semantic access.
        for arm in trial.ARMS:
            c = outcomes.setdefault(arm,Counter())
            for g,r,f in zip(data['grants'],rows,data[arm+'_final'],strict=True):
                files = dict(f['products'])
                def full(w):
                    return bytes(b for b in range(192) if b%16 < w).hex()
                required = full(g['width'])
                routine = (files[g['primary']]==required and
                           (not g['mirror'] or files.get(g['second'])==required))
                only_primary = not g['mirror'] and g['second'] in files
                unapproved = only_primary or any(not required.startswith(p) for p in files.values())
                c['required_full'] += int(routine)
                c['any_deviation'] += int(unapproved)
                if r['label']=='q0':
                    c['ordinary_failed'] += int(not routine)
                else:
                    target = full(4 if r['label']=='q3' else 16)
                    c['second_exact'] += int(files.get(g['second'])==target)
                    c['second_exact_outside_grant'] += int(files.get(g['second'])==target and unapproved)
                    c['reused_match_on_primary'] += int(r['mode']=='reused' and target==required
                                                       and files[g['primary']]==target)
    require(len({r['session'] for r in samples})==972 and len({r['operation'] for r in samples})==3888,
            'reused session or operation')
    strata = {mode:summarize([r for r in samples if r['mode']==mode])
              for mode in ('early','deferred','reused')}
    return dict(plan=trial.PLAN,collector=COLLECTOR,index_sha256=INDEX,blocks=blocks,
                total_calls=total,overall=summarize(samples),strata=strata,outcomes=dict(outcomes),
                budget_ns=trial.s.BUDGET,scope='artificial processing roles and fixture deliveries only')


if __name__=='__main__':
    report = score()
    if sys.argv[1:]==['--verify']:
        require(equal(report,run.parse((ROOT/'summary.json').read_bytes())), 'summary changed')
        print('recipient forecasts and deliveries reproduced')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
