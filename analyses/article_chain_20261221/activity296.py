"""Minimal branch-event projection, no actor identities, commits or release contents."""
from urllib.request import urlopen
from collections import Counter
import json
import re
import sys
import time
from capture296 import HERE,GITHUB,Path,check,save,ms,sha
from history296 import one,registered,parallel,PAIRS,NAMES,TIMES

BRANCH = HERE/'branch296.json'
DOCUMENTS = HERE/'documents296.json'
URL = GITHUB+'/activity?ref=refs%2Fheads%2Fmain&time_period=year&per_page=100'
FIRST,LAST = '2026-03-14','2026-05-15'


def branch():
    url = URL
    records = []
    visited = set()
    previous = None
    while url:
        check(url not in visited and len(visited)<60)
        visited.add(url)
        for i in range(3):
            try:
                with urlopen(url,timeout=30) as resp:
                    check(resp.status==200 and resp.geturl()==url)
                    data = json.load(resp)
                    more = resp.headers.get('Link','')
                break
            except (TimeoutError,ConnectionError):
                if i==2:
                    raise
                time.sleep(2**i)
        check(data and len(data)<=100)
        for item in data:
            t = item['timestamp']
            check(item['ref']=='refs/heads/main' and (not previous or ms(t)<=ms(previous)))
            previous = t
            if FIRST<=t[:10]<=LAST:
                check(all(re.fullmatch('[a-f0-9]{40}',item[x]) for x in ('before','after')))
                records.append(dict(at=t,before=item['before'],after=item['after']))
        if previous[:10]<FIRST:
            break
        m = re.search(r'<(https://api\.github\.com/repositories/165670309/activity\?[^>]+)>; rel="next"',more)
        check(m and 'ref=refs%2Fheads%2Fmain' in m[1])
        url = m[1]
    check(records and previous[:10]<FIRST)
    records.reverse()
    check(len(set((e['at'],e['before'],e['after']) for e in records))==len(records))
    return records


def required(rows,requests):
    used = set()
    for name,group in requests.items():
        for r in group:
            stamps = [ms(entry['at']) for entry in rows]
            t = ms(r['at'])
            for dt in (0,250,1000,5000,10000,30000,60000):
                for reserve in (0,1000):
                    ids = [i for i,d in enumerate(stamps) if d+dt<t-reserve]
                    for i in ids[-2:]:
                        used.add((rows[i]['after'],name))
    return used


def documents():
    data = json.loads(BRANCH.read_bytes())
    original = json.loads(NAMES.read_bytes())
    requests = json.loads(PAIRS.read_bytes())
    todo = sorted((r,n) for r,n in required(data,requests) if n not in original.get(r,{}))
    results = {}
    packages = {}
    for (revision,package),value in zip(todo,parallel(one,todo),strict=True):
        results.setdefault(revision,{})[package] = value
        if value is not None:
            packages.setdefault(package,set()).add(value)
    return dict(manifests=results,registry=dict(parallel(registered,sorted(packages.items()))))


if __name__=='__main__':
    dest,collect = {'branch':(BRANCH,branch),'docs':(DOCUMENTS,documents)}[sys.argv[1]]
    data = collect()
    save(dest,data,sys.argv[2:])
    print(dest.name,len(data),sha(dest))
