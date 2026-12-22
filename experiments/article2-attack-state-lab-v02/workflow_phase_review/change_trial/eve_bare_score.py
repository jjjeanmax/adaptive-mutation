"""Remove purpose and replay on guest events. No online latency claim."""
from collections import Counter
import json
from pathlib import Path
import sys

from . import eve_service as trial, eve_service_score as prior, run
from ..evaluate import pinned, require
from ..relation import PHASES
from ..task_assignment import register_unclassified, EXECUTION
from ..task_replay import TaskPhaseObserver
from ..task_service import REQUEST, RESULT, MAP


SOURCES = {k:v for k,v in trial.SOURCES.items() if k != 'scope'}
SOURCES['owner'] = dict(SOURCES['owner'],without_purpose=True)
ARMS = ('available','dropped','neighbor')
KEYS = ('session','task','operation','version')
REPORT = Path(__file__).with_name('bare.json')


def prepare(key, msg, response, boundaries, start, stamp):
    """Whitelisted inputs. Excludes purpose and all previous decisions."""
    identity = run.binding_fields(key)
    token, version = msg['operation'], msg['version']
    record = dict(operation_id=token,operation_version=version)
    def event(source, kind, **fields):
        return dict(body=dict(identity,source_id=source,kind=kind,asof_ns=stamp,**record,**fields),
                    source_id=source,evidence_id=run.digest(run.encode([token,source])))
    return [register_unclassified(identity,token,version,start),
            event('runtime', EXECUTION),event('caller', REQUEST,complete=True,items=[msg['request']]),
            event('boundaries',MAP,complete=True,items=boundaries),
            event('service',RESULT,complete=True,items=[response])]


def replay(public, calls, traces):
    seen = set()
    last = -1
    for job in public['jobs']:
        observers = [{a:TaskPhaseObserver(trial.binding(job,i,public['domain']), SOURCES, measured_work=True)
                      for a in ARMS} for i in range(2)]
        for version in (1,2):
            records = [[],[]]
            for peer in trial.CHANNELS:
                for i,t in enumerate(job['tasks']):
                    call = next(calls)
                    r = next(traces[peer])
                    require(call['peer']==peer and r==call['reply'] and r['session']==job['session']
                            and r['task']==t and r['version']==version and r['nonce'] not in seen
                            and last<=call['sent_ns']<=call['arrived_ns']
                            and all(r[k]==v for k,v in call['request'].items()),'inconsistent journal')
                    if peer=='origin' and i==0:
                        start = call['sent_ns']
                    seen.add(r['nonce'])
                    last = call['arrived_ns']
                    records[i].append({k:r[k] for k in (*KEYS,{'origin':'request','target':'result',
                                                                'zones':'entries'}[peer])})
            # A logical replay tick immediately after the last input, not a delivery measurement.
            cut = last
            for lane,group in enumerate(observers):
                client, service, boundaries = records[lane]
                require(all(x[k]==client[k] for x in (service,boundaries) for k in KEYS), 'operation mismatch')
                outputs = {}
                for arm,observer in group.items():
                    reply = records[1-lane][1] if arm=='neighbor' else service
                    events = prepare(observer.key,client,reply['result'],boundaries['entries'],start,cut)
                    for e in events[:-1] if arm=='dropped' else events:
                        trial.s.feed(observer,e,cut)
                    row = observer.decide(cut+1)
                    require(row['issued_ns'] is None and row['valid_until_ns'] is None
                            and row['context_only_phases']==list(PHASES) and 'q0' in row['phases'],
                            'unearned certainty')
                    outputs[arm] = row['phases']
                yield (client['session'],client['task'],version),outputs
    require(all(next(it,None) is None for it in (calls,*traces.values())), 'extra inputs')


def score():
    pins = run.parse(pinned(prior.ROOT/'index.json',prior.INDEX))
    def data(name):
        return pinned(prior.ROOT/name,pins[name])
    def lines(name):
        return map(run.parse,data(name+'.jsonl').splitlines())
    public = run.parse(data('public.json'))
    rows = list(replay(public,lines('calls'),{peer:lines(peer) for peer in trial.CHANNELS}))
    require(len(rows)==5184 and len(dict(rows))==5184,'bad roster')
    frozen = run.digest(run.encode(rows))
    require(public['truth_sha256']==pins['truth.jsonl'],'assignment mismatch')
    labels = {}
    for job,r in zip(public['jobs'],lines('truth'),strict=True):
        require(all(job[k]==r[k] for k in job) and len(r['bits'])==4,'changed assignments')
        for i,b in enumerate(r['bits']):
            labels[job['session'],job['tasks'][i%2],1+i//2] = b
    results = {}
    for arm in ARMS:
        outputs = Counter()
        for key,arms in rows:
            role = labels[key]
            truth = ('q0','q0','q0','q1','q2','q4')[role]
            phases = arms[arm]
            outputs[truth+' -> '+','.join(phases)] += 1
        results[arm] = dict(sorted(outputs.items()))
    return dict(archive_index=prior.INDEX,logical_outputs_sha256=frozen, operations=len(rows),arms=results,
                measured_delivery=False, independent_incidents=0, scope='Retrospective synthetic service replay')


if __name__ == '__main__':
    data = score()
    if sys.argv[1:]==['--verify']:
        require(data==json.loads(REPORT.read_text(encoding='utf-8')), 'unclassified replay changed')
        print('Reproduced 5184 operations without purpose source, three arms')
    else:
        print(json.dumps(data,sort_keys=True,indent=2))
