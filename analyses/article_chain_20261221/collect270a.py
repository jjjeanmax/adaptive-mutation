"""Read bounded public logs as data only. Retain equality tags, never command lines."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from collect196 import HERE, get, artifact, millis, digest, check, write
from pair251a import read

LIMIT = 8*1024*1024
INFO = re.compile(r'\[task ([^]]+)\].*? INFO - (.*)')
# Accept only flat lists of plain single-quoted arguments, no escapes.
WORD = re.compile(r"'([^'\\]*)'(?:, |$)")


def scope(msg):
    if not msg.startswith('Calling [') or 'runtests.py' not in msg:
        return None
    match = re.fullmatch(r'Calling \[(.*)\] with output_timeout \d+',msg)
    if not match:
        return []
    text = match[1]
    args = []
    pos = 0
    while pos < len(text):
        item = WORD.match(text,pos)
        if not item:
            return []
        args.append(item[1])
        pos = item.end()
    if not any(x.endswith('/runtests.py') for x in args):
        return []
    # Only the trailing sequence of absolute suite paths, no local file arguments.
    paths = []
    for arg in reversed(args):
        if not arg.startswith('/'):
            break
        if arg.startswith('/builds/') or not arg.rstrip('/'):
            return []
        paths.append(digest(arg.split('?',1)[0].split('#',1)[0].rstrip('/').encode()))
    return sorted(set(paths))


def parse(stream, row):
    data = stream.read(row['length'])
    check(digest(data)==row['prefix_sha256'])
    identity = ('] Task ID: '+row['task']).encode()
    check(any(l.startswith(b'[taskcluster ') and l.endswith(identity) for l in data.splitlines()))
    mark = sha256(data)
    n = len(data)
    found = []
    first = None
    for line in stream:
        if n+len(line)>LIMIT:
            break
        n += len(line)
        mark.update(line)
        part = INFO.fullmatch(line.decode('utf8','replace').rstrip('\r\n'))
        if not part:
            continue
        if 'TEST-START |' in part[2]:
            first = millis(part[1])
            break
        paths = scope(part[2])
        if paths is not None:
            found.append((millis(part[1]),paths))
    at,values = found[0] if len(found)==1 else (None,[])
    if at is not None:
        check(at>=row['common']['done'])
    return dict(count=len(found),issued=at,paths=values,first=first,
                prefix_length=n,prefix_sha256=mark.hexdigest())


def jobs():
    known = read('allocation196')
    first = read('moz196')
    for g,v in read('transfer196').items():
        data = first[g] if g in first else v['data']
        for row in data['rows']:
            if row['task'] in known[g]:
                check(row['run']==0)
                yield g,data['build'],row


def worker(entry):
    group,build,row = entry
    report = get(artifact(row['task'],'logs/live_backing.log'),lambda f:parse(f,row))
    return dict(group=group,build=build,task=row['task'],run=row['run'],
                read=row['common']['at'],done=row['common']['done'],**report)


def collect():
    with ThreadPoolExecutor(4) as pool:
        records = list(pool.map(worker,jobs()))
    check(len(records)==len({r['task'] for r in records})==34)
    return dict(rows=records,source=digest(Path(__file__).read_bytes()),
                plan=digest((HERE/'PLAN270.md').read_bytes()),delivery=None,corporate=None)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    write('worker270a',collect(),len(sys.argv)==2)
