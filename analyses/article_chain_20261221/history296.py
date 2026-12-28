"""Main-branch times from GH Archive, revision metadata and manifest projections."""
from datetime import date,timedelta
from itertools import chain
from urllib.parse import quote
from urllib.request import urlopen
from capture296 import (json,sys,Path,check,save,pull,parallel,sha,ms,PAIRS,JOBS,REFS,
                        NAMES,HERE,GITHUB,VER,re,REG,registry)

UPDATES = HERE/'updates296.json'


def day_info(day):
    tomorrow = str(date.fromisoformat(day)+timedelta(days=1))
    query = ("SELECT created_at,head_sha FROM github_events WHERE event_type='PushEvent' "
             "AND repo_name='TanStack/router' AND ref='refs/heads/main' "
             f"AND created_at >= '{day} 00:00:00' AND created_at < '{tomorrow} 00:00:00' "
             "ORDER BY created_at FORMAT TSV")
    with urlopen('https://play.clickhouse.com/?query='+quote(query),timeout=30) as resp:
        check(resp.status==200)
        events = []
        for line in resp:
            at,rev = line.decode().rstrip('\n').split('\t')
            check(not rev or re.fullmatch('[a-f0-9]{40}',rev))
            events.append(dict(at=at.replace(' ','T')+'Z',revision=rev or None))
    revisions = pull(GITHUB+f'/commits?sha=main&since={day}T00:00:00Z&until={day}T23:59:59Z&per_page=100')
    check(len(revisions)<100)
    items = [dict(revision=r['sha'],at=r['commit']['committer']['date'],
                  parents=[p['sha'] for p in r['parents']]) for r in revisions]
    check(all(x['at'][:10]==day for x in events+items))
    return day,dict(events=events,commits=sorted(items,key=lambda t:t['at']))


def observations():
    times = {e['at'][:10] for row in json.loads(PAIRS.read_bytes()).values() for e in row}
    times.update(r['active'][:10] for r in json.loads(JOBS.read_bytes())['jobs'])
    return dict(parallel(day_info,sorted(times)))


def known_inputs():
    jobs = json.loads(JOBS.read_bytes())['jobs']
    pairs = json.loads(PAIRS.read_bytes())
    refs = json.loads(REFS.read_bytes())
    history = json.loads(UPDATES.read_bytes())
    todo = set()
    for package,group in pairs.items():
        for event in group:
            stamp = ms(event['at'])
            # Superset of delayed candidates. Loading a manifest does not reveal it to the model.
            for j in jobs:
                if ms(j['started'])-1000<=stamp<=ms(j['closed'])+301000:
                    todo.add((j['revision'],package))
            origin = refs.get(package+'@'+event['version'])
            if origin:
                todo.add((origin['revision'],package))
            for changes in history.values():
                for change in changes['commits']:
                    if 0<stamp-ms(change['at'])<=900_000:
                        todo.add((change['revision'],package))
    return sorted(todo)


def one(item):
    commit,package = item
    check(re.fullmatch('[a-f0-9]{40}',commit))
    registry(package)
    path = 'packages/'+package.split('/')[1]+'/package.json'
    doc = pull('https://raw.githubusercontent.com/TanStack/router/'+commit+'/'+path)
    if doc is None or doc.get('name')!=package:
        return None
    check(re.fullmatch(VER,doc['version']))
    return doc['version']


def assemble():
    todo = known_inputs()
    versions = parallel(one,todo)
    signals = {}
    for (revision,package),version in zip(todo,versions,strict=True):
        signals.setdefault(revision,{})[package] = version
    return signals


def registered(item):
    pkg,versions = item
    doc = pull(REG+registry(pkg))
    check(doc['name']==pkg)
    return pkg,{v:doc['time'].get(v) for v in versions if v is not None}


def versions():
    by_pkg = {}
    for items in json.loads(NAMES.read_bytes()).values():
        for pkg,v in items.items():
            by_pkg.setdefault(pkg,set()).add(v)
    return dict(parallel(registered,sorted(by_pkg.items())))


TIMES = HERE/'registered296.json'
if __name__=='__main__':
    method = {'updates':(UPDATES,observations),'manifests':(NAMES,assemble),'times':(TIMES,versions)}
    path,fn = method[sys.argv[1]]
    data = fn()
    save(path,data,sys.argv[2:])
    print(path.name,len(data),sha(path))
