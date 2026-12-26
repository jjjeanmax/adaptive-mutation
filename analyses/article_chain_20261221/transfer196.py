"""Same frozen purpose rule, separate build groups and a receiver-scope control."""
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
import json
import re
import sys
import collect196 as c
from collect196 import check,BASE,COMMON,HERE,pack,digest,millis
from predict196 import forecasts
from dispatch196 import prior_list,source
from outcome196 import committed

NEW = {
 'QACmzZZHQXKAF8qgQvWYEQ':('VgdkVc0HT76Fhm-dK2XW_Q',6),
 'RSLQkSL2RqCUjDWVIX1dkQ':('Y5rVcGrXQq237957xTYWLQ',3),
 'ez7KIeNqRga99uIboCn79w':('aVPE_pRDQWWO0vey9eLoMA',6),
 'Mxta6cN9Qnms91GyiWCYhg':('WIPXWLsASw-ZY5vBTrckYw',10),
}


def choose(group):
    build,n = NEW[group]
    page = c.read_json('task-group/'+group+'/list?limit=250')
    check(page['taskGroupId']==group and len(page['tasks'])==250)
    selected = {}
    for entry in page['tasks']:
        task = entry['task']
        fetch = task['payload'].get('env',{}).get('MOZ_FETCHES')
        if (task['taskQueueId']!=c.QUEUE or build not in task['dependencies']
                or not fetch or digest(fetch.encode())!=c.FETCH):
            continue
        key = entry['status']['taskId']
        check(task['taskGroupId']==group and key not in selected and re.fullmatch(r'[\w-]{22}',key))
        selected[key] = sorted((x['task'], x['artifact'].removeprefix('public/build/'))
                               for x in json.loads(fetch) if x['extract'] is True)
        check(len(selected[key])==4)
    check(len(selected)==n,'selection drift, use saved snapshot')
    return selected


def scope(prefix,build,row):
    addr = BASE+'task/'+build+'/artifacts/public/build/'+COMMON
    found = None
    read = downloaded = None
    for line in prefix.split(b'\n'):
        m = re.match(r'\[task ([^]]+)\].*? INFO - (.*)',line.decode('utf-8','replace').rstrip('\r\n'))
        if not m:
            continue
        if m[2]=='Fetch '+addr+' into memory':
            break
        if m[2].startswith('Reading from file ') and m[2].endswith('/target.test_packages.json'):
            read = millis(m[1])
        if re.fullmatch(r'Downloaded [0-9]+ bytes\.',m[2]):
            downloaded = millis(m[1])
        p = re.fullmatch(r'Downloading and extracting to .*? these dirs (.+) from '+re.escape(addr),m[2])
        if p:
            paths = sorted(p[1].split(', '))
            check(found is None and all(paths))
            found = dict(scope=digest(pack(paths)),whole=paths==['*'],at=millis(m[1]))
    return dict(extract=found,read=read,downloaded=downloaded)


def capture(group,old):
    build = (old[group]['build'] if group in old else NEW[group][0])
    rows = {r['task']:r for r in old[group]['rows']} if group in old else choose(group)
    def worker(task):
        def read(f):
            if group in old:
                row = rows[task]
                prefix = f.read(row['length'])
            else:
                captured = BytesIO()
                def lines():
                    for line in f:
                        captured.write(line)
                        yield line
                row = c.prefix(lines(),task,build,rows[task])
                prefix = captured.getvalue()
            dispatch = prior_list(prefix,build,row)
            return row,dispatch,scope(prefix,build,row)
        return c.get(c.artifact(task,'logs/live_backing.log'),read)
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(worker,sorted(rows)))
    info = {r['task']:s for r,_,s in results}
    if group in old:
        return dict(extra=info)
    catalog = c.read_json('task/'+build+'/artifacts/public/build/target.test_packages.json')
    return dict(extra=info,lists={r['task']:p for r,p,_ in results},
                data=dict(build=build,catalog=catalog,rows=[r for r,_,_ in results]))


def collect():
    old = source()
    out = {}
    for g in [*NEW,*old]:
        out[g] = capture(g,old)
        print(g,len(out[g]['extra']),flush=True)
    return out


def predict(data):
    committed()
    old = source()
    out = {}
    for g,part in data.items():
        res = {} if g in old else forecasts(g,part['data'],part['lists'])
        res['scope_only'] = {}
        for task,info in part['extra'].items():
            e = info['extract']
            res['scope_only'][task] = None if not e else 'reftest' if e['whole'] else 'web-platform'
        out[g] = res
    return dict(groups=out,transcript=digest(pack(data)),program=digest((HERE/'transfer196.py').read_bytes()))


if __name__=='__main__':
    args = sys.argv[1:]
    if '--collect' in args:
        c.write('transfer196',collect(),'--write' in args)
    data = json.loads((HERE/'transfer196.json').read_bytes())
    c.write('sealed196d',predict(data),'--write' in args)
