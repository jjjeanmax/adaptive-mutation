"""Reproduce the live decision prefix before opening the three reference plans."""
from collections import Counter
import json
from pathlib import Path
import sys

from . import eve_handle as trial, run
from .eve_origin_score import classify
from .eve_ownership_score import equal
from ..evaluate import natural, pinned, require
from ..relation import PHASES

ROOT = Path(__file__).with_name('eve_handle_measured')
INDEX = '6601e5614a6d819598113f59f1489398d34df5e75e873e1f2cf33ab15da5cb40'
CODE = '979857611c5fc87966b479324939aeb0e2fcb104'
MODES = dict(items='q1', access='q2', lookup='q3', channel='q4', storage='q5')
TARGETS = ('intended','opened','written')


def replay(*, watch=None):
    root = ROOT if watch is None else watch.ROOT
    index = INDEX if watch is None else watch.INDEX
    plan = trial.PLAN if watch is None else watch.PLAN
    peers = trial.PEERS if watch is None else watch.PEERS
    extra = set() if watch is None else {'custody.jsonl'}
    pins = run.parse(pinned(root/'index.json',index))
    require(set(pins)=={'public.json','frozen.json','calls.jsonl','service_final.jsonl',
                        'predictions.jsonl','service_plan.jsonl','orders.jsonl','switches.jsonl',
                        'outcomes.jsonl',*(k+'.jsonl' for k in peers),*extra}, 'unexpected archive')
    raw = {name:pinned(root/name,digest) for name,digest in pins.items()}
    job = run.parse(raw['public.json'])
    seal = run.parse(raw['frozen.json'])
    require(job['plan']==plan and job['service_sha256']==pins['service_plan.jsonl']
            and job['orders_sha256']==pins['orders.jsonl'] and job['switches_sha256']==pins['switches.jsonl']
            and seal['pins']=={k:pins[k+'.jsonl'] for k in ('predictions','calls')}, 'seal mismatch')
    logs = {k:[run.parse(line) for line in raw[k+'.jsonl'].splitlines()]
            for k in (*peers,'predictions','calls')}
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
                and natural(event['local_ns']) and event['local_ns']>local[peer]
                and trial.o.echo(req,event), 'guest mismatch')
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
        trial.perform(job['jobs'], job['domain'], call, lambda:mark(next(ticks)), save,
                      watch=watch.Watch() if watch else None)
    except StopIteration:
        raise ValueError('truncated logs') from None
    require(all(next(stream,None) is None for stream in (*inputs.values(),ticks)) and len(reads)==3072
            and len(logs['predictions'])==2048 and len(logs['calls'])==(22528 if watch else 18944),
            'trailing or missing evidence')

    def revealed(kind):
        return [run.parse(line) for line in raw[kind+'.jsonl'].splitlines()]

    orders, modes, switches, final = map(revealed, ('orders','service_plan','switches','outcomes'))
    custody = revealed('custody') if watch else []
    require(not watch or len(custody)==3072,'missing writer evidence')
    records = []
    history = {}
    for event in logs['predictions']:
        i,s,p = event['index'],event['slot'],event['part']
        op = event['operation']
        j = 4*i+s
        report = final[j]
        require(orders[i]['index']==modes[i]['index']==switches[i]['index']==i
                and all(event[k]==report[k] for k in ('index','slot','session','task','version','operation')),
                'unbound endpoint')
        mechanism = MODES[modes[i]['mode'][s]]
        promised = orders[i]['route'][s]=='review'
        early = switches[i]['draw'][s]==0
        late = switches[i]['later'][s]==0
        opened = promised ^ early
        written = report['actual']=='review'
        if watch:
            middle = switches[i]['middle'][s]==0
            fact = custody[6*(j//2)+2*(p-1)+j%2]
            require(fact['operation']==op and fact['op']==('open' if p==1 else 'step')
                    and fact['actual'] in ('local','review')
                    and (fact['actual']=='review')==(opened^(middle and p==2)), 'writer mismatch')
            opened = fact['actual']=='review'
            early = opened!=promised
            late = late^(middle and p==1)
        require(written==opened^late, 'endpoint did not match schedule')
        latency = event['received_ns']-event['start_ns']
        from_order = event['received_ns']-event['order_ns']
        gap = reads[op,p+1]-event['received_ns']
        in_time = gap>0 and latency<=trial.f.s.BUDGET
        predicted = {}
        for arm,a in event['results'].items():
            options = tuple(a['phases'])
            require(options and len(options)==len(set(options)) and set(options)<=set(PHASES),'invalid prediction')
            if arm in trial.ARMS and len(options)==1:
                require(not a['blockers'] and natural(a['valid_until_ns'])
                        and a['valid_until_ns']>event['received_ns'],'unsupported singleton')
            if arm not in (*trial.ARMS,'context'):
                require(a['actionable'] is False,'diagnostic only')
            predicted[arm] = options
        predicted['always_local'] = ('q0',)
        forced = [q for q in predicted['mechanism'] if q!='q0']
        predicted['usage_only'] = tuple(forced) if len(forced)==1 else tuple(PHASES)
        if s>1:
            predicted['neighbor'] = history[i,1-s%2,p]['predicted']['observed']
        record = dict(index=i,slot=s,part=p,version=event['version'],predicted=predicted,
                      intended=mechanism if promised else 'q0',opened=mechanism if opened else 'q0',
                      written=mechanism if written else 'q0',early=early,late=late,mechanism=mechanism,
                      latency=latency,order=from_order,gap=gap,
                      snapshot=event['received_ns']-event['current_ns'],timely=in_time)
        history[i,s,p] = record
        records.append(record)
    if watch:
        return watch.summary(records,history,len(logs['calls']))
    return dict(plan=trial.PLAN,code=CODE,index=INDEX,calls=len(logs['calls']),
                by_cut={str(p):summarize([r for r in records if r['part']==p],history) for p in (1,2)})


def summarize(rows,history):
    require(len(rows)==1024,'missing point')
    def target_report(target):
        def compare(sample,arm):
            c = classify(sample,target,arm)
            n = c['n']
            c['passes_both'] = (5*c['timely_correct']>=4*n and 20*c['excluded']<=n) if n else None
            return c

        by_arm = {}
        for arm in sorted(rows[-1]['predicted']):
            by_arm[arm] = dict(all=compare(rows,arm),
                               by_role={k:compare([r for r in rows if r[target]==k],arm) for k in PHASES})
        pairs = {}
        comparisons = ('dual','held','kernel') if 'dual' in rows[0]['predicted'] else ()
        for arm in ('observed','joined','consensus','mechanism',*comparisons):
            changes = Counter()
            for row in rows:
                if row['version']==2:
                    prev = history[row['index'],row['slot']-2,row['part']]
                    event = (prev[target],row[target])
                    ok = all(x['timely'] and x['predicted'][arm]==(x[target],) for x in (prev,row))
                    changes[event,ok] += 1
            pairs[arm] = {a+' -> '+b:dict(n=changes[(a,b),True]+changes[(a,b),False],
                                           timely_correct=changes[(a,b),True])
                          for a in PHASES for b in PHASES}
        stratified = {}
        for early in (0,1):
            for late in (0,1):
                group = [r for r in rows if (r['early'],r['late'])==(early,late)]
                stratified[f'early={early},late={late}'] = {
                    k:compare(group,k) for k in ('observed','consensus','joined')}
        return dict(arms=by_arm,transitions=pairs,relocations=stratified)

    def latency(k):
        ordered = sorted(row[k] for row in rows)
        return dict(maximum=ordered[-1],p95=ordered[(95*len(rows)-1)//100],
                    within_250ms=sum(ns<=trial.f.s.BUDGET for ns in ordered))

    # Transport, timestamp and ambiguity checks remain distinct from the test of the routine class.
    return dict(operation_ns=latency('latency'),order_ns=latency('order'),snapshot_ns=latency('snapshot'),
                min_gap_ns=min(r['gap'] for r in rows),timely=sum(r['timely'] for r in rows),
                targets={k:target_report(k) for k in TARGETS})


if __name__ == '__main__':
    report = replay()
    if sys.argv[1:]==['--verify']:
        require(equal(report,run.parse((ROOT/'summary.json').read_bytes())), 'summary changed')
        print('Replayed both judgments for 1024 operations. Six conditional roles, no incident labels.')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
