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
    pins=json.loads(read('pins289t.json'))
    raw=json.loads(read('timing289t.json'))
    score=json.loads(read('scores289t.json'))
    check(raw['pins']==score['pins']==digest('pins289t.json'))
    check(score['raw']==digest('timing289t.json'))
    for f in ('audit289t.py','diagnostic289t.py','PLAN289T.md','observations286.zb64',
              'applications286.zb64','diagnostic287t.py','diagnostic288t.py'):
        check(digest(f)==pins[f])
    observations=decode(read('observations286.zb64'))
    application=decode(read('applications286.zb64'))
    check(application['observations']==pins['observations286.zb64'])
    samples=decode(raw['rows'].encode())
    check(len(samples)==768 and len(set(raw['fields']))==28)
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
            if k:
                check(r['first_input']<r['source']==r['old_first']<r['feed']<r['ready']<r['activation'])
                check(r['notified']<=r['entry'] if r['revoked'] else r['prepared']<=r['ready'])
            else:
                check(r['notified']<=r['entry'])
            bound=min(r['left'],r['right'])
            limit=min(r['activation']+250000001,r['activation']+bound,r['end'])
            ok=int(r['received']<limit)
            timely+=str(ok)
            key=f"{k}/{job['n']}"
            totals[key].update(n=1, unique=int(expected!=-1),timely=ok*int(expected!=-1),
                all_input_timely=int(expected!=-1 and ok and r['received']-r['first_input']<bound
                                     and r['received']-r['first_input']<=250000000),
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
