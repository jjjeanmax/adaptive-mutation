"""Only public version metadata. No control label inferred from an unlisted edit."""
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sys

from fetch import SITES, SHA, check

HERE=Path(__file__).resolve().parent


def as_time(row):
    return datetime.strptime(row['time'],'%Y-%m-%dT%H:%M:%SZ')


def audit(rows):
    by_key={(z['site'],z['listed']):z['current'] for z in rows}
    check(len(rows)==len(by_key)==54 and {k[0] for k in by_key}==SITES)
    sites=Counter()
    observed=Counter()
    sizes=Counter()
    linked=Counter()
    gaps=[]
    times=[]
    pages=Counter()
    for r in rows:
        site,k,cur,prior = (r[s] for s in ('site','listed','current','previous'))
        sites[site]+=1
        check(type(k) is int and k>0)
        if cur is None:
            check(prior is None)
            continue
        check((site,k)==(cur['site'],cur['revision']))
        observed[site]+=1
        pages[site,cur['page']]+=1
        times.append(as_time(cur))
        if not prior:
            linked['initial' if cur['parent']==0 else 'unavailable']+=1
            continue
        check(prior['site']==site and prior['revision']==cur['parent'] and cur['page']==prior['page'])
        gap=int((as_time(cur)-as_time(prior)).total_seconds())
        check(gap>=0)
        if (site,cur['parent']) in by_key:
            check(prior==by_key[site,cur['parent']])
            linked['listed']+=1
            gaps.append(gap)
        else:
            linked['unlisted']+=1
        if None not in [cur['size'],prior['size']]:
            delta=cur['size']-prior['size']
            sizes['larger' if delta>0 else 'smaller' if delta<0 else 'same']+=1
    return dict(source_sha=SHA,listed=len(rows),available=len(times),
                by_site={s:[observed[s],sites[s]] for s in sorted(sites)},
                first=min(times).isoformat()+'Z',last=max(times).isoformat()+'Z',
                parent=linked,size_changes=sizes,listed_parent_gap_seconds=sorted(gaps),
                pages=len(pages),pages_with_repetitions=sum(n>1 for n in pages.values()),
                repeated_timestamps=len(times)-len(set(times)))


if __name__=='__main__':
    raw=(HERE/'records.json').read_bytes()
    result=dict(audit(json.loads(raw)),metadata_sha=hashlib.sha256(raw).hexdigest())
    path=HERE/'summary.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    else:
        check(result==json.loads(path.read_bytes()))
    print(json.dumps(result,sort_keys=True))
