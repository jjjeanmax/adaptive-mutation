"""Extract only the worker's package list before the common Fetch."""
from concurrent.futures import ThreadPoolExecutor
import json
import re
import sys

from collect196 import HERE, BASE, COMMON, PACKAGE, GROUPS, check, digest, get, artifact, millis, write

PIN = '844ab174500b906c534ce18efcadcced50ed84dd8bceaba76158766de80c3ba3'


def source():
    raw = (HERE/'moz196.json').read_bytes()
    check(digest(raw)==PIN)
    return json.loads(raw)


def prior_list(prefix,build,row):
    check(len(prefix)==row['length'] and digest(prefix)==row['prefix_sha256'])
    found = None
    addr = BASE+'task/'+build+'/artifacts/public/build/'+COMMON
    for line in prefix.split(b'\n'):
        m = re.match(r'\[task ([^]]+)\].*? INFO - (.*)',line.decode('utf-8','replace').rstrip('\r'))
        if not m:
            continue
        if m[2].startswith('Fetch ') and '.tests.tar.zst into memory' in m[2]:
            check(found is not None)
        if m[2]=='Fetch '+addr+' into memory':
            check(millis(m[1])==row['common']['at'])
            return found
        if m[2].startswith('Downloading packages: '):
            # Neither the category suffix nor any task arguments are retained.
            fields = m[2].removeprefix('Downloading packages: ').split(']',1)[0]
            check(found is None and fields.startswith('['))
            fields = fields[1:].split(', ')
            check(all(re.fullmatch("'"+PACKAGE+"'",x) for x in fields))
            at = millis(m[1])
            check(at>=row['manifest'] and all(at<=x['at'] for x in row['prior']))
            found = dict(at=at,packages=sorted(x[1:-1] for x in fields))
    raise ValueError('common Fetch absent')


def capture():
    def one(item):
        build,row = item
        raw = get(artifact(row['task'],'logs/live_backing.log'),lambda f:f.read(row['length']))
        return row['task'],prior_list(raw,build,row)
    data = source()
    jobs = [(data[g]['build'],r) for g in GROUPS for r in data[g]['rows']]
    with ThreadPoolExecutor(4) as pool:
        out = dict(pool.map(one,jobs))
    check(len(out)==len(jobs))
    return out


if __name__=='__main__':
    write('dispatch196',capture(),sys.argv[1:]==['--write'])
