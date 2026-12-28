"""Independent paired recount on saved timings. No estimating or remeasurement."""
from base64 import b64decode
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import zlib

HERE = Path(__file__).resolve().parent


def read(name, expected):
    raw = (HERE / name).read_bytes().replace(b'\r\n', b'\n')
    if sha256(raw).hexdigest() != expected:
        raise ValueError(name)
    return raw


def check(ok):
    if not ok:
        raise ValueError('inconsistent paired timing records')


def decode(raw):
    return json.loads(zlib.decompress(b64decode(raw.strip(), validate=True)))


def audit():
    pins = 'd2c92e89c8223078dfe3a27970632ff9fd82b814c31114e0d844af234d2d1725'
    raw = '64d7093da605e1609dc88b8cbb6e21ec44372299b741101bb7a8801e1953be40'
    score = 'ca29980fb854f744a36a622a7c24a6da0fc9731978b71e57a73d54dfd21ebab3'
    source = json.loads(read('pins287t.json', pins))
    times = json.loads(read('timing287t.json', raw))
    summary = json.loads(read('scores287t.json', score))
    check(times['pins'] == summary['pins'] == pins and summary['raw'] == raw)
    for name in ('diagnostic287t.py','PLAN287T.md'):
        read(name, source[name])
    apps = decode(read('applications286.zb64', source['applications286.zb64']))
    obs = decode(read('observations286.zb64', source['observations286.zb64']))
    check(apps['observations'] == source['observations286.zb64'])
    samples = decode(times['rows'].encode())
    check(len(samples)==768)
    counts, breakdown, paired = {}, {}, {}
    for (first,rows),job,record in zip(samples,apps['ledger'],obs['rows'],strict=True):
        check(first in (0,1) and len(rows)==2)
        dates = [dict(zip(times['fields'],values,strict=True)) for values in rows]
        check(dates[first]['end'] < dates[1-first]['activation'])
        # Infer who required the dispatch from the two input tables, without
        # using either the scenario number or the archived decision as truth.
        missing = {t for t,k,v in set(map(tuple,job['wanted']))-set(map(tuple,job['done']))}
        names = job['tasks']
        need = -1 if job['planned'] or len(missing)!=1 else names.index(missing.pop())
        check(record['answer'] == [None if need==-1 else names[need],1])
        timely = []
        for method,r in enumerate(dates):
            group = str(method)+'/'+str(job['n'])
            counter = counts.setdefault(group,Counter())
            extra = breakdown.setdefault(group,Counter())
            check(r['which']==need and r['phases']==1 and
                  r['revoked']==int(record['previous'] is not None))
            check(0 < r['left'] and 0 < r['right'] and r['begin']<r['end'])
            check([r[z] for z in times['fields'][:9]] == sorted(r[z] for z in times['fields'][:9]))
            deadline = min(r['activation']+min(r['left'],r['right']), r['end'],
                           r['activation']+250000001)
            ok = int(r['received'] < deadline)
            counter.update(n=1, unique=int(need!=-1), timely=ok*int(need!=-1),
                           strict_q0=ok, stale_withheld=r['revoked'])
            timely.append(ok)
            budget = min(r['left'],r['right'])
            before = r['end_parts']-r['activation']
            decision = r['issued']-r['end_parts']
            tail = r['received']-r['issued']
            extra.update(samples=1, prepare_alone=int(decision>=budget),
                         even_without_prepare=int(before+tail>=budget),
                         even_without_collection=int(decision+tail>=budget),
                         even_without_both=int(tail>=budget),
                         tail_after_check=int(r['received']-r['checked']>=budget),
                         receive_alone=int(r['received']-r['sent']>=budget))
        if need!=-1:
            paired.setdefault('paired/'+str(job['n']),Counter())[str(tuple(timely))]+=1
    for group,stat in counts.items():
        check(stat['n']==384 and all(summary['counts'][group][k]==v for k,v in stat.items()))
    for group,stat in paired.items():
        check(summary['counts'][group]==stat)
    return breakdown


if __name__=='__main__':
    print(json.dumps(audit(),sort_keys=True,indent=2))
