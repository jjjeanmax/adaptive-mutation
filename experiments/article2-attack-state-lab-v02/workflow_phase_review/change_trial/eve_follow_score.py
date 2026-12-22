"""Verify the frozen online stream before auditing blind assignment, mechanisms and timing."""
from collections import Counter
import json
from pathlib import Path
import sys

from . import eve_follow as trial, run
from .eve_ownership_score import equal
from ..evaluate import natural, pinned, require
from ..relation import PHASES


ROOT = Path(__file__).with_name('eve_follow_measured')
INDEX = 'ab927c2f3fd740db8a3a1f91c7e36f870c8c2b33ccb0c70bf95f2cd6da7c5298'
CODE = '81cb76a5e79c45fddbc9ac93cbb01dfe3de94acb'


def replay():
    pins = run.parse(pinned(ROOT/'index.json',INDEX))
    raw = {name:pinned(ROOT/name,digest) for name,digest in pins.items()}
    job = run.parse(raw['public.json'])
    seal = run.parse(raw['frozen.json'])
    require(job['plan']==trial.PLAN and job['truth_sha256']==pins['truth.jsonl']
            and seal['pins']=={k:pins[k+'.jsonl'] for k in ('predictions','calls')}, 'seal mismatch')
    logs = {k:[run.parse(line) for line in raw[k+'.jsonl'].splitlines()]
            for k in ('consumer','reader','predictions','calls')}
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
    labels, neighbor, details = {}, {}, {}
    for roster,line in zip(job['jobs'],raw['truth.jsonl'].splitlines(),strict=True):
        truth = run.parse(line)
        roles = truth.pop('bits')
        require(equal(truth,roster) and len(roles)==4,'roster mismatch')
        for idx,r in enumerate(roles):
            key = roster['session'],roster['tasks'][idx%2],1+idx//2
            labels[key] = 'q'+str(r)
            neighbor[key] = 'q'+str(roles[1-idx%2])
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
    records = []
    for row in logs['predictions']:
        key = tuple(row[k] for k in ('session','task','version'))
        choices = row['estimate']['phases']
        data = row['control']
        latency = row['received_ns']-row['start_ns']
        gap = reads[row['operation'],row['part']+1] - row['received_ns']
        require(row['estimate']['secondary_mode'] and row['estimate']['valid_until_ns'] is None,
                'unexpected single-use grant')
        records.append(dict(version=key[2],role=labels[key],part=row['part'],ns=latency,gap=gap,
                            timely=latency<=trial.s.BUDGET and gap>0,excluded=labels[key] not in choices,
                            mechanism=choices==['q0',details[key]],singleton=choices==[labels[key]],
                            ambiguous=len(choices)>1,neighbor=labels[key]==neighbor[key],
                            presence=data['presence']==details[key],lookup=details[key]=='q3',
                            **{k:data[k]==list(PHASES) for k in trial.CONTROLS}))
    require(Counter((r['part'],r['role']) for r in records)=={
        (i,p):n for i in (1,2) for p,n in [('q0',512),('q3',256),('q5',256)]},'unbalanced assignments')
    return dict(plan=trial.PLAN,collector=CODE,index_sha256=INDEX,guest_calls=len(logs['calls']),
                observations=len(records),budget_ns=trial.s.BUDGET,
                scope='actual local use of synthetic records, unclassified operation context',
                parts={str(i):summarize([r for r in records if r['part']==i]) for i in (1,2)})


def summarize(rows):
    ns = sorted(r['ns'] for r in rows)
    def group(part):
        def count(field):
            return sum(r[field] for r in part)
        return dict(n=len(part),lookup=count('lookup'),timely=count('timely'),
                    correct_usage_pair=count('mechanism'),presence_agrees=count('presence'),
                    timely_correct_singleton=sum(r['timely'] and r['singleton'] for r in part),
                    ambiguous=count('ambiguous'),excluded=count('excluded'),
                    controls_all_six={k:count(k) for k in trial.CONTROLS})
    return dict(all=group(rows), per_role={k:group([r for r in rows if r['role']==k]) for k in ('q0','q3','q5')},
                max_ns=max(ns),p95_ns=ns[(95*len(ns)-1)//100],min_gap_ns=min(r['gap'] for r in rows),
                neighbor_correct=sum(r['neighbor'] for r in rows if r['version']==2),neighbor_n=512)


if __name__ == '__main__':
    report = replay()
    if sys.argv[1:]==['--verify']:
        require(equal(report,run.parse((ROOT/'summary.json').read_bytes())), 'summary changed')
        print('Replayed both judgments for 1024 operations and checked coordinator receipt times.')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
