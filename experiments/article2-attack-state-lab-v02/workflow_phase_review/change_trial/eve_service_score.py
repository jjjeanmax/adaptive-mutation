"""Verify the collection seals, reconstruct each decision before joining the plan."""
from collections import Counter
import json
from pathlib import Path
import sys

from . import eve_service as trial, run
from ..evaluate import natural, pinned, require
from ..task_stream import WORK_VERSION
from ..task_support import support_blocks


ROOT = Path(__file__).with_name('eve_service_measured')
COLLECTOR = 'dcd7b42bf61934e6286cbc5802ef3c5265234e2e'
INDEX = 'c465e28e0fbb7fbf270ba34a591826e23145765b823809cbfb0300ce18126e06'
BUDGET = trial.s.BUDGET


def read_files():
    pins = run.parse(pinned(ROOT/'index.json', INDEX))
    require(set(pins) == {'public.json','frozen.json','calls.jsonl','predictions.jsonl','close.jsonl',
                          'origin.jsonl','target.jsonl','zones.jsonl','truth.jsonl'}, 'incomplete index')
    data = {}
    for name,pin in pins.items():
        raw = pinned(ROOT/name,pin)
        data[name.split('.')[0]] = run.parse(raw) if name.endswith('.json') else raw
    require(data['public']['plan'] == trial.PLAN and data['public']['truth_sha256'] == pins['truth.jsonl']
            and data['frozen']['pins']=={k:pins[k+'.jsonl'] for k in ('calls','predictions','close')},
            'different plan or broken seal')
    return data


def replay(data):
    stream = {k:map(run.parse, raw.splitlines()) for k,raw in data.items()
              if k not in ('public','frozen','truth')}
    domain = data['public']['domain']
    last, seen, local, seq = 0, set(), Counter(), Counter()
    saved = []
    def mark(stamp):
        nonlocal last
        require(natural(stamp) and last<=stamp<=data['frozen']['frozen_ns'], 'noncausal clock')
        last = stamp

    for job in data['public']['jobs']:
        observers = trial.setup(job, domain)
        for version in (1,2):
            end = next(stream['close'])
            keys = [dict(session=job['session'],task=t,operation=op,version=version)
                    for t,op in zip(job['tasks'],end['operations'],strict=True)]
            require(len(keys) == 2, 'missing lane')
            batch = [next(stream['predictions']) for _ in range(2*len(trial.ARMS))]
            start, cut, tick = [batch[0][k] for k in ('start_ns','cut_ns','tick_ns')]
            mark(start)
            records = [[],[]]
            for peer in trial.CHANNELS:
                for lane, key in enumerate(keys):
                    entry = next(stream['calls'])
                    mark(entry['sent_ns'])
                    mark(entry['arrived_ns'])
                    reply = next(stream[peer])
                    seq[peer] += 1
                    nonce = entry['request']['nonce']
                    expected = dict(key,nonce=nonce)
                    if peer == 'target':
                        expected.update(request=records[lane][0]['request'])
                    require(entry['peer']==peer and entry['request']==expected and nonce not in seen
                            and all(reply[k]==v for k,v in expected.items()) and reply==entry['reply']
                            and reply['seq']==seq[peer] and natural(reply['local_ns'])
                            and reply['local_ns']>=local[peer], 'guest journal disagreement')
                    seen.add(nonce)
                    local[peer] = reply['local_ns']
                    records[lane].append(reply)
            mark(cut)
            mark(tick)
            require(tick>cut, 'input not yet available')
            for pos, entry in enumerate(batch):
                lane, idx = divmod(pos,len(trial.ARMS))
                arm = trial.ARMS[idx]
                obs = observers[lane][arm]
                trial.update(obs,arm,records[lane],records[1-lane],start,cut)
                row = obs.decide(tick)
                mark(entry['issued_ns'])
                mark(entry['received_ns'])
                require(all(entry[k]==v for k,v in keys[lane].items()) and entry['arm']==arm
                        and (start,cut,tick)==(entry['start_ns'],entry['cut_ns'],entry['tick_ns'])
                        and entry['prediction']==trial.report(row), 'prediction changed')
                if len(row['phases']) == 1:
                    require(not support_blocks(dict(row, type='decision', observer_profile=WORK_VERSION)),
                            'unsupported singleton')
                saved.append((entry,end['closed_ns'],records[lane][0]))
            mark(end['closed_ns'])
    require(all(next(s,None) is None for s in stream.values()), 'unassigned rows')
    return saved


def summarize(rows):
    counts = Counter()
    delays = []
    for phases, truth, received, start, closed, expires in rows:
        on_time = received-start <= BUDGET and received < closed and (expires is None or received < expires)
        delays.append(received-start)
        counts['n'] += 1
        counts['late'] += int(not on_time)
        counts['excluded'] += int(truth not in phases)
        counts['ambiguous'] += int(len(phases)>1)
        counts['wrong_singleton'] += int(len(phases)==1 and phases!=[truth])
        counts['timely_correct'] += int(on_time and phases==[truth])
    delays.sort()
    n = len(delays)
    return dict(counts, p50_lower_ns=delays[(n-1)//2], p95_ns=delays[(95*n-1)//100], max_ns=delays[-1],
                descriptive_pass=5*counts['timely_correct']>=4*n and 20*counts['excluded']<=n)


def score():
    data = read_files()
    saved = replay(data)
    labels = {}
    for job, truth in zip(data['public']['jobs'], map(run.parse,data['truth'].splitlines()),strict=True):
        require(all(job[k]==truth[k] for k in job) and len(truth['bits'])==4, 'different task roster')
        for pos, bit in enumerate(truth['bits']):
            labels[job['session'],job['tasks'][pos%2],1+pos//2] = bit
    require(len(labels)==5184 and len(saved)==25920, 'wrong sample')
    arms = {arm:[] for arm in (*trial.ARMS,'context')}
    for entry, end, source in saved:
        role = labels[entry['session'],entry['task'],entry['version']]
        q = ('q0','q0','q0','q1','q2','q4')[role]
        require(source['incident'] is (role>=3) and source['request']['fields']==
                [('items','access','channel')[role%3]], 'execution differs from plan')
        prediction = entry['prediction']
        info = (q, entry['received_ns'], entry['start_ns'], end, prediction['valid_until_ns'])
        arms[entry['arm']].append((role,(prediction['phases'],*info)))
        if entry['arm']=='paired':
            arms['context'].append((role,(prediction['context_only_phases'],*info)))
    names = ('routine_list','routine_check','routine_channel','q1','q2','q4')
    report = {}
    for arm, rows in arms.items():
        report[arm] = {name:summarize([r for b,r in rows if b==role]) for role,name in enumerate(names)}
        report[arm]['total'] = summarize([r for _,r in rows])
        report[arm]['q0'] = summarize([r for b,r in rows if b<3])
    return dict(index_sha256=INDEX, plan=trial.PLAN, collector=COLLECTOR, budget_ns=BUDGET, arms=report,
                sessions=1296, operations=len(labels), predictions=len(saved), calls=3*len(labels),
                scope='programmed purposes, logical zones, local parsing before coordinator closure')


if __name__ == '__main__':
    report = score()
    if sys.argv[1:] == ['--verify']:
        require(report==run.parse((ROOT/'summary.json').read_bytes()), 'service summary changed')
        print('service trial reproduced')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
