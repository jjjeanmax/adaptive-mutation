"""Verify W-Q1 native session, durable boundary, and causal telemetry records."""
from bisect import bisect_left
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re

from .runtime import CODES,FIELDS,MAX_AGE_NS,SCHEDULE,require


PARTITIONS={'TRAIN':range(12),'CALIBRATION':range(12,20),'POLICY':range(20,32),'TEST':range(32,52)}
SOURCE='operational_queue/v1'


def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def read(path,expected=None):
    raw=Path(path).read_bytes()
    require(expected is None or sha256(raw).hexdigest()==expected,'changed evidence: '+Path(path).name)
    return json.loads(raw)


def registration(folder):
    reg=read(folder/'registration.json')
    require(reg['profile']==SOURCE and reg['clock']=='CLOCK_MONOTONIC' and reg['boot'] and reg['run_id']
            and type(reg['registered_ns']) is int,'missing registered native queue/clock')
    require(digest(folder/'protocol.json')==reg['protocol_sha256'],'protocol pin')
    for fn,pin in reg['code_sha256'].items():
        require(Path(fn).name==fn and digest(folder/fn)==pin,'registered collection code or protocol mismatch')
    groups={g['group']:g for g in reg['groups'] if g['split'] in PARTITIONS}
    require(len(groups)==52 and len(groups)==sum(g['split'] in PARTITIONS for g in reg['groups']),
            'expected 52 unique formal components')
    seen=set()
    for split,indices in PARTITIONS.items():
        for i in indices:
            g=groups[i]
            require(g['split']==split and len(g['sessions'])==8,'frozen group or split changed')
            for s in g['sessions']:
                sid=s['sid']
                require(type(sid) is str and re.fullmatch('[a-f0-9]{32}',sid) and sid not in seen and
                        tuple(s['tick_offsets_ns'])==SCHEDULE,'session identity or schedule changed')
                seen.add(sid)
    return reg,groups


def known(intervals,t):
    possible=False
    for lo,hi,end,upper_end in intervals:
        if hi is not None and end is not None and hi<=t<end:
            return 1
        possible|=(lo is None or t>=lo) and (upper_end is None or t<upper_end)
    return None if possible else 0


def boundaries(folder,sid,outcome,files,begin,end):
    require(outcome['roster_complete'] is True,'incomplete job roster')
    name=sid+'.lifecycle.jsonl'
    raw=(folder/name).read_bytes()
    require(sha256(raw).hexdigest()==files[name],'lifecycle integrity')
    want,got=Counter(),Counter()
    for c in CODES:
        ivs=outcome['truth'][c]
        require(type(ivs) is list and outcome['operations'][c]==3*len(ivs),'positive task completion')
        for lo,hi,a,b in ivs:
            require(type(lo) is int and type(hi) is int and begin<=lo<=hi<=end,'invalid begin bracket')
            require((a is None and b is None) or
                    (type(a) is int and type(b) is int and hi<=a<=b<=end),'invalid end bracket')
            want[(c,'BEGIN',lo,hi)]+=1
            if a is not None:
                want[(c,'END',a,b)]+=1
    for line in raw.splitlines():
        id_,c,kind,pair=json.loads(line)
        require(id_==sid and c in CODES and len(pair)==2,'marker binding')
        got[(c,kind,*pair)]+=1
    require(want==got,'physical lifecycle markers and truth intervals differ')


def samples(record,begin,end):
    seq=record['samples']
    last=begin-1
    for s in seq:
        lo,t=s['lower_ns'],s['received_ns']
        require(type(lo) is int and type(t) is int and begin<=lo<=t<=end and
                lo>=last and t>last and type(s['ok']) is bool,'malformed observation sequence')
        if s['ok']:
            require(all(type(s[k]) is int and s[k]>=0 for k in FIELDS) and
                    s['a_depth']<=s['a'] and s['b_depth']<=s['b'],'invalid open-work counts')
        else:
            require(all(s[k] is None for k in FIELDS),'failed observation has data')
        last=t
    return seq,[s['received_ns'] for s in seq]


def partition(root,split,truth=False):
    root=Path(root)
    reg,groups=registration(root)
    require(split in PARTITIONS,'unknown partition')
    previous=reg['registered_ns']
    beginning=None
    all_rows=[]
    absent={c:set() for c in CODES}
    inputs={}
    close=lambda data,i: (data['run_id'],data['group'],data['split'])==(reg['run_id'],i,split)
    for i in PARTITIONS[split]:
        name=f'g{i:03d}'
        folder=root/name
        man=read(folder/'manifest.json')
        require(close(man,i),'manifest binding')
        obs=read(folder/'source.json',man['files']['source.json'])
        require(close(obs,i) and obs['clock']==reg['clock'] and obs['boot']==reg['boot'],'source binding')
        begin,end=obs['started_ns'],obs['finished_ns']
        require(previous<begin<end,'overlapping groups or preregistration failure')
        if beginning is None:
            beginning=begin
        previous=end
        inputs[name]={'source':man['files']['source.json']}
        ss={s['sid']:s for s in obs['sessions']}
        ids={s['sid'] for s in groups[i]['sessions']}
        require(ids==ss.keys() and len(obs['sessions'])==8 and
                len({(s['pid'],s['pid_start']) for s in ss.values()})==8,'source roster/generation')
        refs={}
        if truth:
            ground=read(folder/'truth.json',man['files']['truth.json'])
            require(close(ground,i) and (ground['boot'],ground['clock'],ground['started_ns'],ground['finished_ns'])
                    ==(reg['boot'],reg['clock'],begin,end),'truth epoch differs')
            refs={s['sid']:s for s in ground['sessions']}
            require(refs.keys()==ids and len(ground['sessions'])==8,'truth session roster')
            inputs[name]['truth']=man['files']['truth.json']
        for sid,s in ss.items():
            require(type(s['pid']) is int and s['pid']>0 and type(s['pid_start']) is int and s['pid_start']>=0
                    and begin<=s['origin_ns'] and s['ticks']==[s['origin_ns']+x for x in SCHEDULE] and
                    s['ticks'][-1]<=end,'original session or tick grid')
            obs_seq,times=samples(s,begin,end)
            skey=f'{name}/{sid}'
            if truth:
                boundaries(folder,sid,refs[sid],man['files'],begin,end)
                for c in CODES:
                    if not refs[sid]['truth'][c]:
                        absent[c].add(skey)
            for tick in s['ticks']:
                j=bisect_left(times,tick)-1
                latest=obs_seq[j] if j>=0 else None
                usable=(latest is not None and latest['ok'] and tick-latest['received_ns']<=MAX_AGE_NS)
                all_rows.append({'tick_id':f'{skey}/{tick}','session':skey,'group':i,
                                 'sample':({k:latest[k] for k in FIELDS} if usable else None),
                                 'Y':{c:known(refs[sid]['truth'][c],tick) if truth else None for c in CODES}})
    payload={'partition':split,'registration':digest(root/'registration.json'),'inputs':inputs}
    return all_rows,absent,sha256(json.dumps(payload,sort_keys=True).encode()).hexdigest(),(beginning,previous)
