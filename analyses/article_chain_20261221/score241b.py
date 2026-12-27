"""Audit of the execution ledger and actual cell mutations. No phase labels."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
import zlib

import live241b as trial
from live241b import HERE, DEST, DUE, digest, pack, require, MODES, STATES, REPEATS, SIZES
from score240 import distribution

OUT = HERE/'score241b.json'
MATCH = 150_000


def owner_at(log,stamp):
    if log['begin']<stamp<log['end']:
        return 0
    if log.get('retry',stamp)<stamp<log.get('retry_end',stamp):
        return 1
    return -1


def matched(actions):
    require(len(actions)==len(STATES))
    spans = {}
    for origin in ('issued','emitted'):
        durations = [a['decision']-t[origin] for t,a in actions]
        spans[origin] = max(durations)-min(durations)
    return max(spans.values())<=MATCH,spans


def replay(observer,t,j):
    trial.start(observer.feed,j,t)
    prefix = {k:t[k] for k in ('accepted','marker','seen','fields','issue')}
    answer = trial.predict(observer.feed,j,prefix)
    require((t['bound'],t['mask'],t['fixed'])==
            (trial.linked(answer,j),answer['main'],answer['fixed']))
    trial.close(observer,j,t['close'])


def interval(log,t,j,order):
    case = log['case']
    require(set(t['actions'])==set(MODES))
    require(t['issued']<=t['bind']<log[f'open{j}']==t['accepted']<t['seen']<=t['fields'])
    require(t['fields']<t['issue']<=t['emitted']<t['read']<log[f'before{j}'])
    require(t['marker']==0)
    q = t['probe']
    require(log[f'before{j}']<q['start']<=q['stop']<log[f'between{j}'])
    require(q['owner']==owner_at(log,q['start'])==owner_at(log,q['stop']) and q['operation']==j)
    for k,total in (t['work1'],t['work2']):
        require(type(k) is int and k>=0 and total==k*sum(range(256)))
    last = log[f'between{j}']
    for mode in order:
        a = t['actions'][mode]
        require(last<=a['begin']<=a['entered']<=a['decision']<=a['complete']<=a['done'])
        last = a['done']
    require(last<log[f'released{j}']<t['close'])
    require(('retry' in log)==('retry_end' in log)==case.startswith('retry'))
    if j:
        require(log['open1']<log['end'])
        if case=='active':
            require(last<log['end']<=log['released1'])
        elif case.endswith('_before'):
            require(log['before1']<=log['end']<q['start'])
        else:
            require(log['between1']<=log['end']<t['actions'][order[0]]['begin'])
        if 'retry' in log:
            require(log['end']<=log['retry']<t['actions'][order[0]]['begin'] and
                    last<log['retry_end']<=log['released1'])
            if case.endswith('_before'):
                require(log['retry']<q['start'])
    else:
        require(t['bind']<log['begin']<=log['open0'] and last<log['end'])
        require(log['released0']<log['open1'])


def classify(log,t,a,j,mode):
    q = t['probe']
    owner = owner_at(log,a['decision'])
    require(owner==owner_at(log,a['complete']))
    require(not a['decision']<=log['end']<=a['complete'])
    expected = dict(cache=0,query=q['owner'],locked=owner)
    require((a['owner'],a['operation'])==(expected[mode],j))
    valid = t['bound'] and t['mask'].bit_count()==1
    allowed = valid and a['owner']==0 and a['decision']<t['issued']+DUE
    require(a['change']==allowed and a['cell']==(t['mask'] if allowed else 0))
    active = owner==0
    timely = t['read']<a['decision'] and a['complete']<t['issued']+DUE
    stale = allowed and not active
    return Counter(n=1,linked=int(t['bound']),single=int(valid),unknown=int(t['mask']==63),
                   applied=int(allowed),active=int(active),ended=int(not active),
                   eligible=int(active and valid and timely),live_single=int(active and valid),
                   retained=int(active and allowed and timely),stale=int(stale),
                   before_end=int(active and allowed),missed=int(active and valid and not allowed),
                   nonuse=int(active and not allowed),
                   retry=int(owner==1),on_retry=int(stale and owner==1),
                   after_query=int(stale and q['owner']==0),late=int(not timely),
                   slot_only_stale=int(valid and owner==1 and timely))


def durations(t,a):
    return dict(issued=a['decision']-t['issued'],emitted=a['decision']-t['emitted'],
                check=a['done']-a['begin'],in_lock_or_body=a['complete']-a['entered'],
                query_to_use=a['decision']-t['probe']['stop'],
                preliminary_read=t['probe']['stop']-t['probe']['start'])


def passed(counts):
    return bool(counts['live_single'] and counts['ended'] and not counts['stale']
                and counts['live_single']==counts['retained'] and not counts['late'])


def audit(data):
    require(data['pins']==trial.pins())
    model = trial.observe239.model()
    stats = defaultdict(Counter)
    stamps = defaultdict(lambda:defaultdict(list))
    spans = defaultdict(list)
    counts = Counter()
    seq = trial.conditions(REPEATS*len(SIZES))
    last = -1
    for b,(lower,delay,order) in zip(data['blocks'],trial.plan(REPEATS),strict=True):
        require((b['lower'],b['delay'],b['order'])==(lower,delay,list(order)))
        require(sorted(s['ledger']['case'] for s in b['sessions'])==sorted(STATES))
        for sample in b['sessions']:
            log = sample['ledger']
            require(log['case']==next(seq))
            obs = trial.guard240.Session('s',0,model,original=True)
            require(len(sample['records'])==2)
            for j,t in enumerate(sample['records']):
                require(last<t['issued'])
                last = t['close']
                interval(log,t,j,order)
                replay(obs,t,j)
                require(t['probe']['start']>=t['issued']+2*delay//5)
                for mode in MODES:
                    require(t['actions'][mode]['begin']>=t['issued']+delay)
        for j,position in enumerate(('first','repeat')):
            matched_all = True
            for mode in MODES:
                entries = [s['records'][j] for s in b['sessions']]
                comparable,ranges = matched([(x,x['actions'][mode]) for x in entries])
                matched_all &= comparable
                stem = position+'/'+mode
                counts[stem] += int(comparable)
                for k,v in ranges.items():
                    spans[stem+'/'+k].append(v)
                for sample,t in zip(b['sessions'],entries,strict=True):
                    log = sample['ledger']
                    a = t['actions'][mode]
                    item = classify(log,t,a,j,mode)
                    for key in (stem,stem+'/'+log['case'],stem+'/'+str(lower)):
                        stats[key].update(item)
                    if comparable:
                        stats[stem+'/matched'].update(item)
                    for k,v in durations(t,a).items():
                        stamps[stem][k].append(v)
                    for key in ('issued','emitted'):
                        stamps[stem+'/'+log['case']][key].append(durations(t,a)[key])
            counts[position+'/common'] += int(matched_all)
            if matched_all:
                for mode in MODES:
                    for sample in b['sessions']:
                        t = sample['records'][j]
                        item = classify(sample['ledger'],t,t['actions'][mode],j,mode)
                        stats[position+'/'+mode+'/common'].update(item)
    require(next(seq,None) is None)
    tests = {}
    for mode in MODES:
        key = 'repeat/'+mode
        require(stats[key]['n']==120 and stats['first/'+mode]['n']==120)
        tests[mode] = dict(all=passed(stats[key]),
                           matched=passed(stats[key+'/matched']) if counts[key]>=12 else None,
                           common=passed(stats[key+'/common']) if counts['repeat/common']>=12 else None)
    return dict(pins=data['pins'],python=data['python'],checksum=digest(DEST),
                checker=digest(Path(__file__)),tests=tests,blocks=len(data['blocks']),
                matched=counts,counts=stats,span_ns={k:distribution(v) for k,v in spans.items()},
                ns={name:{k:distribution(v) for k,v in row.items()} for name,row in stamps.items()},
                corporate=None,phase_accuracy=None)


def read():
    raw = zlib.decompress(b64decode(DEST.read_bytes().strip(),validate=True))
    data = json.loads(raw)
    require(pack(data)==raw)
    return data


if __name__ == '__main__':
    require(sys.argv[1:] in ([],['--write']))
    raw = pack(audit(read()))
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    require(raw==OUT.read_bytes().replace(b'\r\n',b'\n'))
    print(digest(OUT))
