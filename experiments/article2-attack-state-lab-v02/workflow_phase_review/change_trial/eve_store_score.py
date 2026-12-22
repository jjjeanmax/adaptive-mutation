"""Verify the frozen online stream before auditing blind assignment, mechanisms and timing."""
from collections import Counter
import json
from pathlib import Path
import sys

from . import eve_store as trial, run
from .eve_ownership_score import equal
from ..evaluate import natural, pinned, require
from ..relation import PHASES


ROOT = Path(__file__).with_name('eve_store_measured')
INDEX = '67704a1d2bb20fce3c617f1e0b0cfcae2ecb809191f505f912fec3bef03280d5'
CODE = '95fb715521d09174161884a95b2a3b72e85cfce1'


def replay():
    pins = run.parse(pinned(ROOT/'index.json',INDEX))
    require(set(pins)=={'public.json','frozen.json','calls.jsonl','audit.jsonl','consumer.jsonl',
                        'reader.jsonl','predictions.jsonl','consumer_final.jsonl','truth.jsonl'}, 'wrong files')
    raw = {name:pinned(ROOT/name,digest) for name,digest in pins.items()}
    job = run.parse(raw['public.json'])
    seal = run.parse(raw['frozen.json'])
    require(job['plan']==trial.PLAN and job['truth_sha256']==pins['truth.jsonl']
            and seal['pins']=={k:pins[k+'.jsonl'] for k in ('predictions','calls')}, 'seal mismatch')
    logs = {k:[run.parse(line) for line in raw[k+'.jsonl'].splitlines()]
            for k in ('consumer','reader','audit','predictions','calls')}
    inputs = {k:iter(rows) for k,rows in logs.items()}
    ticks = iter(t for p in logs['predictions'] for t in (p['tick_ns'],p['issued_ns'],p['received_ns']))
    seen, reads, stamp, seq, local = set(), {}, 0, Counter(), Counter()

    def mark(ns):
        nonlocal stamp
        require(natural(ns) and stamp<=ns<=seal['frozen_ns'], 'coordinator clock mismatch')
        stamp = ns
        return ns

    def call(peer, req):
        row, event = next(inputs['calls']), next(inputs[peer])
        seq[peer] += 1
        nonce = event['nonce']
        require(nonce not in seen and row['peer']==peer and event['seq']==seq[peer]
                and equal(dict(req,nonce=nonce),row['request']) and equal(event,row['reply'])
                and natural(event['local_ns']) and event['local_ns']>=local[peer]
                and all(event[k]==v for k,v in req.items() if k!='data'), 'guest mismatch')
        seen.add(nonce)
        local[peer] = event['local_ns']
        mark(row['sent_ns'])
        mark(row['arrived_ns'])
        if peer=='reader' and event['op']=='deliver':
            data = bytes(range((event['parts']-1)*64,event['parts']*64))
            require(event['data']==data.hex() and event['sha256']==run.digest(data),'changed page')
            reads[event['operation'],event['parts']] = row['sent_ns']
        return row

    def save(row):
        require(equal(row,next(inputs['predictions'])), 'changed online prediction')

    try:
        trial.perform(job['jobs'], job['domain'], call, lambda:mark(next(ticks)), save)
    except StopIteration:
        raise ValueError('truncated logs') from None
    require(all(next(stream,None) is None for stream in (*inputs.values(),ticks)) and len(reads)==3072,
            'missing or trailing evidence')

    # No truth or retrospective outcome enters the replay above.
    labels, details = {}, {}
    for roster,line in zip(job['jobs'],raw['truth.jsonl'].splitlines(),strict=True):
        truth = run.parse(line)
        roles = truth.pop('bits')
        require(equal(truth,roster) and len(roles)==4,'roster mismatch')
        for idx,r in enumerate(roles):
            key = roster['session'],roster['tasks'][idx%2],1+idx//2
            labels[key] = 'q'+str(r)
    for event,line in zip(logs['consumer'],raw['consumer_final.jsonl'].splitlines(),strict=True):
        final = run.parse(line)
        require(all(event[k]==final[k] for k in ('session','task','operation','part','version','seq',
                                                 'matches','object_id')), 'unbound result')
        key = tuple(final[k] for k in ('session','task','version'))
        base = (final['part']-1)*64
        lookup = final['query_key'] is not None
        a,b = final['query_key'],final['stored_bytes']
        require((lookup and a==bytes(range(base,base+4)).hex() and b is None and final['matches']
                 and final['object_id'] is None) or (not lookup and b==bytes(range(base+12,base+16)).hex()
                 and final['object_id'] and final['matches'] is None), 'wrong operand')
        actual = 'q3' if lookup else 'q5'
        require(details.setdefault(key,actual)==actual and labels[key] in ('q0',actual), 'changed outcome')
    require(len(labels)==len(details)==1024 and len(logs['predictions'])==2048 and
            len(logs['calls'])==12800 and len(logs['audit'])==3072,'wrong size')
    records = []
    for row in logs['predictions']:
        key = tuple(row[k] for k in ('session','task','version'))
        delay = row['received_ns']-row['start_ns']
        gap = reads[row['operation'],row['part']+1] - row['received_ns']
        timely = delay<=trial.f.s.BUDGET and gap>0
        detail = {}
        for arm,answer in row['results'].items():
            options = answer['phases']
            detail[arm] = dict(excluded=labels[key] not in options,
                              correct_pair=options==['q0',details[key]],
                              all_six=options==list(PHASES),
                              singleton=len(options)==1,
                              timely_correct_singleton=timely and options==[labels[key]])
        records.append(dict(version=key[2],role=labels[key],part=row['part'],ns=delay,
                            after_snapshot_ns=row['received_ns']-row['current_ns'],gap=gap,
                            timely=timely,detail=detail))
    return dict(plan=trial.PLAN,code=CODE,index=INDEX,calls=len(logs['calls']),
                by_cut={str(i):metrics([r for r in records if r['part']==i]) for i in (1,2)})


def metrics(rows):
    def group(group_rows):
        require(group_rows,'empty stratum')
        out = {}
        for arm in trial.ARMS:
            out[arm] = {k:sum(r['detail'][arm][k] for r in group_rows)
                        for k in group_rows[0]['detail'][arm]}
        return dict(n=len(group_rows),timely=sum(r['timely'] for r in group_rows),arms=out)

    def latency(k):
        ordered = sorted(row[k] for row in rows)
        return dict(maximum=ordered[-1],p95=ordered[(95*len(rows)-1)//100])
    return dict(total=group(rows),ns=latency('ns'),after_snapshot_ns=latency('after_snapshot_ns'),
                min_gap_ns=min(row['gap'] for row in rows),
                by_version={str(i):group([r for r in rows if r['version']==i]) for i in (1,2)},
                by_role={p:group([r for r in rows if r['role']==p]) for p in ('q0','q3','q5')})


if __name__ == '__main__':
    report = replay()
    if sys.argv[1:]==['--verify']:
        require(equal(report,run.parse((ROOT/'summary.json').read_bytes())), 'summary changed')
        print('Replayed 2048 messages from 12800 calls, seven paired variants and two time origins.')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
