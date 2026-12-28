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
    pins=json.loads(read('pins291u.json'))
    raw=json.loads(read('timing291u.json'))
    score=json.loads(read('scores291u.json'))
    check(raw['pins']==score['pins']==digest('pins291u.json'))
    check(score['raw']==digest('timing291u.json'))
    for f in ('audit291u.py','diagnostic291u.py','PLAN291U.md','observations286.zb64',
              'applications286.zb64','diagnostic291t.py','timing291t.json','diagnostic290t.py','diagnostic289t.py','test291u.py','diagnostic287t.py','diagnostic288t.py'):
        check(digest(f)==pins[f])
    observations=decode(read('observations286.zb64'))
    application=decode(read('applications286.zb64'))
    check(application['observations']==pins['observations286.zb64'])
    samples=decode(raw['rows'].encode())
    check(len(samples)==768 and len(set(raw['fields']))==49)
    totals,paired,short=defaultdict(Counter),defaultdict(Counter),defaultdict(Counter)
    local=defaultdict(Counter)
    last=ticket=0
    for (perm,rows),obs,job in zip(samples,observations['rows'],application['ledger'],strict=True):
        check(sorted(perm)==[0,1] and len(rows)==2)
        table=[dict(zip(raw['fields'],row,strict=True)) for row in rows]
        for k in perm:
            check(last<table[k]['first_input']<table[k]['activation']<table[k]['committed'])
            last=table[k]['committed']
            ticket+=1
            check(table[k]['ticket']==ticket)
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
            check(r['prepared']<=r['ready'] and r['send']<=r['mirror']<=r['recheck']<=r['committed'])
            check(max(r['received'],r['returned'])<=r['recheck'])
            check(r['begin']<r['progress']<=r['published']<r['finish']==r['end']<=r['retired']<r['returned'])
            check(r['notified']<=r['seen']<=r['verified'])
            check(r['provisional']==int(bool(r['sent_frame'] and r['ticket']==r['observed'])))
            check(r['accepted']<=r['provisional'] and r['send']<=r['validation']<=r['received'])
            if k and r['sent_frame']:
                check(r['progress']<=r['seen']<=r['send'])
            bound=min(r['left'],r['right'])
            limit=min(r['activation']+250000001,r['activation']+bound,r['end'])
            active=0
            if k:
                check(r['progress']<=r['local_applied']<=r['published']<r['end'])
                check(r['local_owner']==expected and r['local_mask']==1 and r['local_gen']==r['generation'])
                check(r['ready']<r['worker_setup']<r['worker_ready']<r['activation'])
                active=int(expected!=-1 and r['local_applied']<limit)
            else:
                check(r['local_owner']==-2 and r['local_applied']==0)
            valid=(r['progress']<=r['send']<=r['received']<r['finish'] and
                   r['observed']==r['ticket'] and r['accepted']==1)
            ok=int(valid and r['received']<limit)
            timely+=str(ok)
            key=f"{k}/{job['n']}"
            totals[key].update(n=1,local_timely=active,local_live=k,
                local_mirror=int(active and r['mirror']<limit), unique=int(expected!=-1),timely=ok*int(expected!=-1),
                all_input_timely=int(expected!=-1 and ok and r['received']-r['first_input']<bound
                                     and r['received']-r['first_input']<=250000000),
                mirror_timely=int(expected!=-1 and ok and max(r['demand'],r['mirror'])<limit),
                source_timely=int(expected!=-1 and ok and r['received']-(r['source'] or r['activation'])<bound),
                strict_q0=ok,stale_withheld=r['revoked'],
                overlaps=int(r['begin']<r['prepared'] and r['entry']<r['end']),
                valid=int(valid),sent=r['sent_frame'],accepted=r['accepted'],
                early_send=int(r['sent_frame'] and r['send']<r['progress']),
                early_accept=int(r['accepted'] and r['received']<r['progress']),
                late_accept=int(r['accepted'] and r['received']>=r['end']),
                before_end=int(r['accepted'] and r['received']<r['end']))
            if expected!=-1:
                # Group by actual owner instead of the scheduled side (which switches in mode 6).
                local[key][str(job['mode'])+'/'+str(expected)]+=active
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
    for group,row in local.items():
        check(score['counts'][group]['local_cells_passed']==sum(x>=26 for x in row.values()))
    return dict(local=local,remote=short)


if __name__=='__main__':
    print(json.dumps(audit(),sort_keys=True))
