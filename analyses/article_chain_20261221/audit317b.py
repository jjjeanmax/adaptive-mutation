"""Independent recount of the single-step rule from primary data and 311B outputs.

No extension class, observation replay, or 317B capture / scoring module used.
"""
from base64 import b64decode
from collections import Counter
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from verify272c import labels, require

HISTORY='0e06695bb914308c05b97a573bdd577a30926912c76bd46d984a28c54ab36762'
FORECAST='6b686e7f1ea2dd4379bdbc74068ec5e2f17caafd745bdf690d4584c8109611c9'
SCORE='40970a695688977787218238ab4e3a7750d9fbee58efb7240e5d784a0fe346c9'


def load(name, pin):
    raw=(HERE/name).read_bytes().replace(b'\r\n',b'\n')
    require(sha256(raw).hexdigest()==pin)
    return json.loads(raw)['results']


def column(record, width, index):
    count, value, digest=record
    raw=zlib.decompress(b64decode(value,validate=True))
    require(len(raw)==width*count and sha256(raw).hexdigest()==digest)
    return raw[index::width]


def visibility(mode,i,n):
    if mode=='clean':
        return [True]*n
    kind,offset=mode.split('/')
    burst=kind=='both_bursts'
    rng=Random(138000+(200 if burst else 100)+i+int(offset))
    if not burst:
        return [rng.random()>=.1 for _ in range(n)]
    lost=rng.random()<.1
    visible=[]
    for _ in range(n):
        visible.append(not lost)
        if rng.random()<(.2 if lost else 1/45):
            lost=not lost
    return visible


def links(run):
    # Reconstruct the preceding call in each serial stream by session equality.
    # This is an offline audit. Time and availability are checked below.
    calls=[x for x in run['events'] if x['source']=='http' and x['target']!='peer'
           and x['received_s']<run['observation_end_s']]
    returns={v['actual_response_binding']['request_id']:Decimal(str(v['time_s']))
             for v in run['clients']}
    times=[Decimal(str(v['received_s'])) for v in calls]
    changes=[Decimal(str(x['received_s'])) for x in run['mutations']]
    catalog=[v['method']=='GET' and (v['path']=='/items' or v['path'].startswith('/items/'))
             for v in calls]
    last={}
    tied=set()
    pairs={}
    for j,item in enumerate(calls):
        before=item['server_session_before_id']
        after=item['server_session_after_id']
        k=last.pop(before,None)
        last[after]=j
        if k is None:
            continue
        if times[j]==times[k]:
            tied.add(j)
            continue
        prev=calls[k]
        if (k not in tied and catalog[j] and catalog[k] and prev['target']==item['target']
                and prev['server_session_before_id']==before and prev['status']==200
                and times[k]<=returns[prev['request_id']]<times[j]
                and 0<times[j]-times[k]<=Decimal('0.250')
                and not any(times[k]<=m<times[j] for m in changes)):
            pairs[j]=k
    return pairs


def run(root):
    source=load('forecasts311b.json',HISTORY)
    next_set=load('forecasts317b.json',FORECAST)
    summary=load('scores317b.json',SCORE)
    meta=json.loads((root.parent/'loopback03-session-analysis-20261105-v2.json').read_bytes())
    totals={arm: Counter() for arm in source}
    files=sorted(meta['source_inventory'])
    for i,(name,ref) in enumerate(zip(files,labels(root),strict=True)):
        run=json.loads((root/'private_runs'/(name+'.json')).read_bytes())
        pairs=links(run)
        for arm,state in source.items():
            for case,previous in state['archive'].items():
                if case.split('/')[0]!=str(i):
                    continue
                visible=visibility(case.split('/',1)[1],i,len(ref))
                baseline=column(previous,8,7)
                actual=column(next_set[arm]['archive'][case],3,1)
                require(len(actual)==len(ref)==len(baseline))
                outcomes=Counter()
                n3=0
                for j,(q,first,*_) in enumerate(ref):
                    k=pairs.get(j)
                    changable=(k is not None and visible[j] and visible[k]
                                and baseline[j]==25 and baseline[k]==8)
                    pred=8 if changable else baseline[j]
                    require(actual[j]==pred)
                    outcomes['n']+=1
                    outcomes['correct']+=int(pred==1<<q)
                    outcomes['excluded']+=int(not pred&(1<<q))
                    outcomes['changed']+=int(changable)
                    outcomes['first_correct']+=int(i in (4,5,10,11) and first and pred==1<<q)
                    n3+=int(q==3 and pred==8)
                totals[arm].update(outcomes)
                if i==5:
                    totals[arm][f'count_{n3}']+=1
                    if n3==26:
                        print(arm,'no margin',case)
    for arm,counts in totals.items():
        scores=summary[arm]['archive']
        for field in ('n','correct','excluded','changed'):
            require(counts[field]==scores['primary']['once'][field])
        require(counts['first_correct']==scores['primary/first_full']['once']['correct'])
        for margin,n in summary[arm]['spare']['primary']['once'].items():
            require(counts['count_'+str(26+int(margin))]==n)
        print(arm,counts)


if __name__=='__main__':
    run(Path(sys.argv[1]))
