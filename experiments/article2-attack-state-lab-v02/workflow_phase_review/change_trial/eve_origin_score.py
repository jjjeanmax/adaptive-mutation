"""Verify the frozen online stream before auditing blind assignment, mechanisms and timing."""
from collections import Counter
import json
from pathlib import Path
import sys

from . import eve_origin as trial, run
from .eve_ownership_score import equal
from ..evaluate import natural, pinned, require
from ..relation import PHASES


ROOT = Path(__file__).with_name('eve_origin_measured')
INDEX = '18f370fe38af35f8310042b2a8af0fecd2605eccdd2736f26bb8fe6086938763'
CODE = 'dd46458b6f7309567a358614193799a2ded27bba'


def replay():
    pins = run.parse(pinned(ROOT/'index.json',INDEX))
    require(set(pins)=={'public.json','frozen.json','calls.jsonl','audit.jsonl','consumer.jsonl',
                        'reader.jsonl','predictions.jsonl','consumer_final.jsonl','truth.jsonl','orders.jsonl',
                        'worker.jsonl','ledger.jsonl','sink.jsonl','switches.jsonl','outcomes.jsonl'}, 'wrong files')
    raw = {name:pinned(ROOT/name,digest) for name,digest in pins.items()}
    job = run.parse(raw['public.json'])
    seal = run.parse(raw['frozen.json'])
    require(job['plan']==trial.PLAN and job['truth_sha256']==pins['truth.jsonl']
            and job['orders_sha256']==pins['orders.jsonl'] and job['switches_sha256']==pins['switches.jsonl']
            and seal['pins']=={k:pins[k+'.jsonl'] for k in ('predictions','calls')}, 'seal mismatch')
    logs = {k:[run.parse(line) for line in raw[k+'.jsonl'].splitlines()]
            for k in (*trial.PEERS,'predictions','calls')}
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
                and trial.echo(req,event), 'guest mismatch')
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
    require(all(next(stream,None) is None for stream in (*inputs.values(),ticks)) and len(reads)==3072
            and len(logs['predictions'])==2048 and len(logs['calls'])==19968,
            'missing or trailing evidence')

    # Only now open order and endpoint files. Neither can enter the replay.
    def items(name):
        return list(map(run.parse,raw[name+'.jsonl'].splitlines()))
    orders = items('orders')
    outcomes = items('outcomes')
    require(len(orders)==256 and len(outcomes)==1024,'missing endpoint')
    mechanism = {}
    for page in items('consumer_final'):
        op = page['operation']
        code = 'q3' if page['query_key'] is not None else 'q5'
        require(mechanism.setdefault(op,code)==code,'mixed use')
    require(len(mechanism)==1024,'missing outcome')
    records = []
    history = {}
    for event in logs['predictions']:
        i,s,p = event['index'],event['slot'],event['part']
        op = event['operation']
        endpoint = outcomes[4*i+s]
        require(orders[i]['index']==i and
                all(event[k]==endpoint[k] for k in ('index','slot','session','task','version','operation')),
                'unbound endpoint')
        planned = orders[i]['route'][s]
        actual = endpoint['actual']
        require({actual,planned}<=set(('local','review')),'unexpected destination')
        expected = 'q0' if planned=='local' else mechanism[op]
        terminal = 'q0' if actual=='local' else mechanism[op]
        latency = event['received_ns']-event['start_ns']
        from_order = event['received_ns']-event['order_ns']
        gap = reads[op,p+1]-event['received_ns']
        in_time = gap>0 and latency<=trial.f.s.BUDGET
        controls = event['results']
        predicted = {}
        for arm,a in controls.items():
            name = tuple(a['phases'])
            require(name and len(name)==len(set(name)) and set(name)<=set(PHASES),'invalid prediction')
            valid = a.get('valid_until_ns')
            if len(name)==1 and arm!='context':
                require(not a['blockers'] and natural(valid) and valid>event['received_ns'],
                        'unsupported or expired singleton')
            predicted[arm] = name
        predicted['always_local'] = ('q0',)
        # A forced file-use classification ignores assignment, unlike no_roots.
        forced = [q for q in predicted['no_roots'] if q!='q0']
        predicted['usage_only'] = tuple(forced) if len(forced)==1 else tuple(PHASES)
        if s>1:
            predicted['neighbor'] = history[i,1-s%2,p]['predicted']['joined']
        record = dict(index=i,slot=s,part=p,version=event['version'],predicted=predicted,
                      expected=expected,terminal=terminal,changed=actual!=planned,
                      latency=latency,order=from_order,gap=gap,
                      snapshot=event['received_ns']-event['current_ns'],timely=in_time)
        history[i,s,p] = record
        records.append(record)
    return dict(plan=trial.PLAN,code=CODE,index=INDEX,calls=len(logs['calls']),
                by_cut={str(p):summarize([r for r in records if r['part']==p],history) for p in (1,2)})


def classify(group,target,arm):
    rows = [r for r in group if arm in r['predicted']]
    matrix = Counter()
    timely,excluded,correct,ambiguous = 0,0,0,0
    for r in rows:
        options = r['predicted'][arm]
        truth = r[target]
        matrix[truth,','.join(options)] += 1
        exact = options==(truth,)
        correct += exact
        excluded += truth not in options
        ambiguous += len(options)>1
        timely += r['timely'] and exact
    return dict(n=len(rows),correct=correct,wrong_single=len(rows)-ambiguous-correct,
                ambiguous=ambiguous,excluded=excluded,timely_correct=timely,
                matrix={a+' -> '+b:n for (a,b),n in sorted(matrix.items())})


def criterion(group,target):
    # These are descriptive cutoffs for the restricted fixture only.
    counts = classify(group,target,'joined')
    n = counts['n']
    return dict(counts,passes_both=(5*counts['timely_correct']>=4*n and
                                   20*counts['excluded']<=n) if n else None)


def summarize(rows,history):
    require(len(rows)==1024,'missing point')

    def group(target):
        compare = {arm:classify(rows,target,arm) for arm in
                   (*trial.ARMS,'context','always_local','usage_only','neighbor')}
        per_code = {q:criterion([r for r in rows if r[target]==q],target) for q in PHASES}
        versions = {str(v):criterion([r for r in rows if r['version']==v],target) for v in (1,2)}
        by_change = {str(int(y)):criterion([r for r in rows if r['changed']==y],target) for y in (True,False)}
        changes = Counter()
        for r in rows:
            if r['version']==2:
                prev = history[r['index'],r['slot']-2,r['part']]
                event = (prev[target],r[target])
                ok = all(x['timely'] and x['predicted']['joined']==(x[target],) for x in (prev,r))
                changes[event,ok] += 1
        transitions = {a+' -> '+b:dict(n=changes[(a,b),True]+changes[(a,b),False],
                                       timely_correct=changes[(a,b),True])
                       for a in ('q0','q3','q5') for b in ('q0','q3','q5')}
        return dict(all=compare,per_code=per_code,versions=versions,by_change=by_change,
                    ordered_pairs=transitions)

    def latency(k):
        ordered = sorted(row[k] for row in rows)
        return dict(maximum=ordered[-1],p95=ordered[(95*len(rows)-1)//100],
                    within_250ms=sum(ns<=trial.f.s.BUDGET for ns in ordered))

    return dict(operation_ns=latency('latency'),order_ns=latency('order'),snapshot_ns=latency('snapshot'),
                min_gap_ns=min(r['gap'] for r in rows),timely=sum(r['timely'] for r in rows),
                current=group('expected'),endpoint=group('terminal'))


if __name__ == '__main__':
    report = replay()
    if sys.argv[1:]==['--verify']:
        require(equal(report,run.parse((ROOT/'summary.json').read_bytes())), 'summary changed')
        print('Replayed both judgments for 1024 operations. Current assignment and terminal effect kept separate.')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
