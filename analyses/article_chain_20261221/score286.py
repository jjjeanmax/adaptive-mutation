"""Verify the frozen observations without reading roles into the estimator."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from statistics import median
import json

import capture286 as a
from capture286 import c
from score285 import decode
from verify285 import load, check, TRACES, LIMIT_NS

OBS = 'acb8d067cbcbf9b4844575e89666b7c7a3fb6b6ede89f139635a97e6c82185ac'
APP = '92abe6816ba9682b0e7b0f79c30772caf6265fe5f9412336b0b14659f4d83647'
OUT = a.HERE / 'scores286.json'


def parts(raw):
    s, q, slot, kind, pieces, complete, start, received = raw
    return a.Parts(c.Scope(*s), c.Call(*q), slot, kind, tuple(map(tuple,pieces)),
                   complete, start, received)


def equal(x, y):
    check(json.dumps(x, sort_keys=True) == json.dumps(y, sort_keys=True), 'mismatch')


def observe(row, opening, setup):
    scopes,q,view,orders,journal = row['observation']
    obs = a.Observation(tuple(c.Scope(*s) for s in scopes), c.Call(*q), decode(view),
                        tuple(map(parts,orders)), tuple(map(parts,journal)))
    first, token, last = opening
    check(first < last <= row['start'] <= obs.batch.sealed <= obs.batch.received
          < row['at'] < row['issued'], 'order of generation')
    check(all(obs.batch.received <= p.read <= p.received < row['at']
              for p in (*obs.orders, *obs.journal)), 'late material')
    model = a.MaterialEstimate(*setup)
    model.estimate(first,c.Call(token,'line0','POST',obs.call.service,c.prior.OPEN))
    model.close(c.Result(token,obs.call.before,200,False),True,access_source=True,closed=last)
    prior = (c.Seen(token,obs.call.before,last),)
    packet = model.prepare(row['at'],obs.call,prior,record=obs)
    equal(packet,row['packet'])
    check(packet is not None, 'incomplete input')
    # The legacy channel gets the same query history. Its phase mask must agree.
    old = c.SharedReadEstimate(*setup)
    old.estimate(first,c.Call(token,'line0','POST',obs.call.service,c.prior.OPEN))
    old.close(c.Result(token,obs.call.before,200,False),True,access_source=True,closed=last)
    base = old.shared(row['at'],obs.call,prior,scopes=obs.scopes,inputs=(obs.batch,))
    check(base.phases == packet.value.phases, 'unintended phase change')
    return obs,packet,base


def replay(row,setup):
    obs,packet,base = observe(row,row['opening'],setup)
    live = tuple(c.Scope(*s) for s in row['live'])
    check(live == obs.scopes and row['legacy']==base.task, 'changed binding')
    equal(a.adverse(obs,row['at']),row['faults'])
    answer = a.current(packet,obs.call,live,row['used'])
    equal(answer,row['answer'])
    equal((obs.call.token, live[0].generation, *answer), row['delivered'])
    check(row['issued'] <= row['verified_at'] <= row['used'] <= row['sent']
          <= row['issued_to_pipe'] < row['received'] <= row['closed']
          and row['sent'] <= row['begin'] < row['end'] <= row['closed']
          and len(row['controls']) == 2 and min(row['controls']) > 0, 'clock')
    old = row['previous']
    if old is not None:
        before,stale,_ = observe(old,row['opening'],setup)
        check(row['activation'] == stale.first <= old['start'] and
              old['issued'] < old['change'] == packet.first <= row['start'] and
              before.call == obs.call and all(s._replace(generation=s.generation+1)==t
              for s,t in zip(before.scopes,live,strict=True)), 'revision')
        equal(a.current(stale,obs.call,live,old['change']),old['checked'])
        equal(old['checked'],[None,63])
        check(stale.value.task != answer.task and stale.value.task in
              [s.task for s in live], 'old task')
    else:
        check(row['activation']==packet.first <= row['start'], 'start')
    return obs


def assess(row,obs,entry,schedule):
    block,n,mode,side = schedule
    tasks = [s.task for s in obs.scopes]
    check((block,n,mode) == (entry['block'],entry['n'],entry['mode'])
          and tasks == entry['tasks'] and entry['token'] == obs.call.token
          and obs.scopes[0].session == entry['session']
          and (row['previous'] is not None) == (mode==6)
          and entry['planned'] == obs.batch.scheduled == (mode==5), 'schedule')
    check(row['closed'] <= entry['applied'] <= entry['committed']
          and entry['total']==n*(n+1)//2 and sorted(entry['updates'])==
          sorted([t,0,entry['total']] for t in tasks), 'outcome')
    for key, docs in [('wanted',obs.orders), ('done',obs.journal)]:
        check(all(len(doc.pieces)==3 for doc in docs), 'piece count')
        check(entry[key] == sorted([doc.scope.task,k,v] for doc in docs
                                    for k,v in doc.pieces), 'source records')
    trace = tuple(entry['trace'])
    index = TRACES[trace]
    check(index == (None if mode in (4,5) else 1-side if mode==6 else side)
          and (mode!=4 or trace==(0,1,1,1)) and (mode!=5 or trace==(1,1,1,1)),
          'control calls')
    expected = None if index is None else tasks[index]
    correct = row['answer'][0] == expected
    q0 = row['answer'][1]==1
    elapsed = row['received'] - row['activation']
    budget = min(row['controls'])
    def timely(delta):
        return delta <= LIMIT_NS and row['received'] < row['end'] and delta < budget
    strict = timely(elapsed)
    tally = dict(n=1, unique=expected is not None, legacy=row['legacy']==expected,
                 legacy_wrong=row['legacy'] is not None and row['legacy']!=expected,
                 first=tasks[0]==expected, correct=correct, strict=strict,
                 unique_on_time=correct and strict and expected is not None,
                 wrong=not correct and row['answer'][0] is not None,
                 before_end=row['received']<row['end'],before_start=row['received']<row['begin'],
                 q0=q0,q0_on_time=strict and q0, excludes_q0=not row['answer'][1]&1,
                 recheck_only=timely(row['received']-row['verified_at']),
                 within_limit=elapsed<=LIMIT_NS, stale_withheld=row['previous'] is not None
                 and row['previous']['checked']==[None,63],
                 shared_wrong=row['faults']['shared'] is not None
                 and row['faults']['shared']!=expected,
                 unsupported=any(v is not None for k,v in row['faults'].items() if k!='shared'))
    durations = dict(control=budget,full=elapsed,prepare=row['at']-row['activation'],
                     infer=row['issued']-row['at'],recheck=row['received']-row['verified_at'],
                     transfer=row['received']-row['issued_to_pipe'])
    return Counter({k:int(v) for k,v in tally.items()}), durations


def score():
    data,h = load(a.OBS)
    check(h==OBS and data['pins']==a.pins(), 'observations or code')
    setup = c.f.model()
    observations = [replay(row,setup) for row in data['rows']]
    ledger,h = load(a.APP)
    check(h==APP and ledger['observations']==OBS, 'outcomes')
    jobs = [{k:v for k,v in entry.items() if k!='trace'} for entry in ledger['ledger']]
    equal(a.verify_dispatch(jobs),ledger['ledger'])
    groups = defaultdict(Counter)
    times = defaultdict(list)
    seen = set()
    for row, obs, entry, plan in zip(data['rows'],observations,ledger['ledger'],
                                     a.schedule(),strict=True):
        check((entry['session'],entry['token']) not in seen, 'duplicate')
        seen.add((entry['session'],entry['token']))
        counts,durations = assess(row,obs,entry,plan)
        _,n,mode,side = plan
        for key in ('all',f'{n}',f'{n}/{mode}',f'{n}/{mode}/{side}',f'mode{mode}'):
            groups[key].update(counts)
            times[key].append(durations)
    passes = {}
    for key,v in groups.items():
        if key.count('/')==2:
            check(v['n']==32,'balance')
            passes[key] = v['correct']==32 and (v['unique']==0 or v['unique_on_time']>=26)
    return dict(observations=OBS,applications=APP,groups=groups,
                median_ns={k:{m:median(t[m] for t in values) for m in values[0]}
                           for k,values in times.items() if k.count('/')==0},
                passes=passes, pass_all=all(passes.values()))


if __name__ == '__main__':
    cli = ArgumentParser()
    cli.add_argument('--write',action='store_true')
    args = cli.parse_args()
    result = score()
    value = json.dumps(result,sort_keys=True,allow_nan=False,indent=2)+'\n'
    if args.write:
        with OUT.open('x',encoding='utf8',newline='\n') as out:
            out.write(value)
    check(OUT.read_text('utf8')==value,'different summary')
    print(result['groups']['all'])
    print({k:v for k,v in result['passes'].items() if not v})
