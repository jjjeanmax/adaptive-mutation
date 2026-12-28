"""Recount archived clocks against task tables. No experiment imports."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
import zlib

BASE = Path(__file__).resolve().parent


def check(ok):
    if not ok:
        raise ValueError('inconsistent clock, record or summary')


def read(file):
    return (BASE/file).read_bytes().replace(b'\r\n',b'\n')


def digest(file):
    return sha256(read(file)).hexdigest()


def decode(raw):
    return json.loads(zlib.decompress(b64decode(raw.strip(),validate=True)))


def audit():
    pins=json.loads(read('pins290t.json'))
    raw=json.loads(read('timing290t.json'))
    score=json.loads(read('scores290t.json'))
    check(raw['pins']==score['pins']==digest('pins290t.json'))
    check(score['raw']==digest('timing290t.json'))
    for f in ('audit290t.py','diagnostic290t.py','PLAN290T.md','observations286.zb64',
              'applications286.zb64','diagnostic289t.py','test290t.py','diagnostic287t.py','diagnostic288t.py'):
        check(digest(f)==pins[f])
    observations=decode(read('observations286.zb64'))
    application=decode(read('applications286.zb64'))
    check(application['observations']==pins['observations286.zb64'])
    samples=decode(raw['rows'].encode())
    check(len(samples)==768 and len(set(raw['fields']))==30)
    totals,paired,short=defaultdict(Counter),defaultdict(Counter),defaultdict(Counter)
    last=0
    for (perm,rows),obs,job in zip(samples,observations['rows'],application['ledger'],strict=True):
        check(sorted(perm)==[0,1] and len(rows)==2)
        table=[dict(zip(raw['fields'],row,strict=True)) for row in rows]
        for k in perm:
            check(last<table[k]['first_input']<table[k]['activation']<table[k]['committed'])
            last=table[k]['committed']
        tasks=job['tasks']
        need={x for x,p,v in set(map(tuple,job['wanted']))-set(map(tuple,job['done']))}
        expected=-1 if job['planned'] or len(need)!=1 else tasks.index(need.pop())
        check(obs['answer']==[None if expected==-1 else tasks[expected],1])
        timely=''
        for k,r in enumerate(table):
            check(r['phases']==1 and r['which']==expected)
            check(r['generation']==r['received_gen']==r['read_gen']==obs['observation'][0][0][-1])
            check(r['revoked']==int(obs['previous'] is not None))
            check(0<r['left'] and 0<r['right'] and r['admit']<=r['begin']<r['end'])
            check(r['entry']<r['prepared']<=r['verified']<=r['received'])
            check(r['activation']<=r['active']<=r['notified']<=r['demand']<r['admit'])
            check(r['first_input']<r['source']==r['old_first']<r['feed']<r['ready']<r['activation'])
            check(r['notified']<=r['entry'] if r['revoked'] and not k else r['prepared']<=r['ready'])
            if k:
                check(r['send']<=r['mirror']<=r['recheck']<=r['committed'])
                check(max(r['received'],r['end'])<=r['recheck'])
            bound=min(r['left'],r['right'])
            limit=min(r['activation']+250000001,r['activation']+bound,r['end'])
            ok=int(r['received']<limit)
            timely+=str(ok)
            key=f"{k}/{job['n']}"
            totals[key].update(n=1, unique=int(expected!=-1),timely=ok*int(expected!=-1),
                all_input_timely=int(expected!=-1 and ok and r['received']-r['first_input']<bound
                                     and r['received']-r['first_input']<=250000000),
                mirror_timely=int(expected!=-1 and ok and max(r['demand'],r['mirror'])<limit),
                source_timely=int(expected!=-1 and ok and r['received']-(r['source'] or r['activation'])<bound),
                strict_q0=ok,stale_withheld=r['revoked'],
                overlaps=int(r['begin']<r['prepared'] and r['entry']<r['end']),
                before_end=int(r['received']<r['end']))
            if expected!=-1:
                # Group by actual owner instead of the scheduled side (which switches in mode 6).
                short[key][str(job['mode'])+'/'+str(expected)]+=ok
        if expected!=-1:
            paired['joint/'+str(job['n'])][timely]+=1
    for group,row in totals.items():
        check(row['n']==384 and row['unique']==256 and
              all(score['counts'][group][k]==v for k,v in row.items()))
        check(len(short[group])==8 and
              score['counts'][group]['cells_passed']==sum(x>=26 for x in short[group].values()))
    for group,row in paired.items():
        check(score['counts'][group]==row)
    return short


if __name__=='__main__':
    print(json.dumps(audit(),sort_keys=True))
