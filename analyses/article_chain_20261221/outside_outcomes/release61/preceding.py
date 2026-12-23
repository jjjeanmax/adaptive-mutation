"""Prospective transport control for a metadata feature on a preceding time interval."""
from concurrent.futures import ThreadPoolExecutor
from urllib.request import Request, urlopen
import json
import sys
from collect61 import HERE, NPM, PACKAGES, check, jobs, pin, receipt, read, wire

VERSIONS = [f'0.5.{i}' for i in range(126,137)]
INDEX = 'https://crates.io/api/v1/crates/tensorlake'
END = '2026-10-08T03:00:00'


def package(n):
    doc=read(NPM+'/'+n)
    check(doc['name']==n)
    return {v:(doc['time'].get(v),doc['versions'].get(v)) for v in VERSIONS}


def other_registry():
    with urlopen(Request(INDEX,headers={'User-Agent':'dissertation-study (github.com/jjjeanmax/adaptive-mutation)'}),
                 timeout=25) as f:
        check(f.geturl()==INDEX)
        data=json.load(f)
    # No date filtering on the left. Retain all visible entries before the incident cutoff.
    check(data['crate']['name']=='tensorlake')
    check(set(data['crate']['versions'])=={r['id'] for r in data['versions']})
    observations=[]
    for r in data['versions']:
        check(r['crate']=='tensorlake' and r['created_at'].endswith('Z'))
        if r['created_at'] < END:
            observations.append(dict(record=r['id'],product=r['crate'],revision=r['num'],
                                     at=r['created_at'],link=r.get('trustpub_data')))
    return sorted(observations,key=lambda t:t['record'])


def collect():
    records=other_registry()
    with ThreadPoolExecutor(4) as pool:
        inventory=dict(zip(PACKAGES[:-1],pool.map(package,PACKAGES[:-1])))
        rows=list(pool.map(receipt,[((n,v),inventory[n][v]) for n in inventory for v in VERSIONS]))
        keys=sorted({(r['run'],r['attempt']) for r in rows if 'run' in r})
        print('Receipts, workflow runs',len(rows),len(keys),flush=True)
        runs=list(pool.map(jobs,keys))
    return dict(receipts=rows,runs=runs,parallel=records)


if __name__=='__main__':
    check(sys.argv[1:] in (['--record'],['--verify']))
    path=HERE/'preceding.json'
    result=collect()
    if sys.argv[1:]==['--record']:
        with path.open('xb') as f:
            f.write(wire(result))
    check(json.loads(path.read_bytes())==result,'public record has changed')
    print(pin(result))
