"""Audit Azure recording reuse and identification from causal prefixes only.

No addresses, filenames, ID values or bodies are included in the output.
Task paths serve as opaque labels, never as observations for the matcher.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit

import capture168 as observer
import outside140 as archive
from prepare135 import HERE, check, digest, read, save

PINS = {
    'sources140.json': 'a81c516cbc04f29b9022b0985c59d02533d4c8e41bc6202bcad0a9c0201b525d',
    'sealed168.json': '44d7fd21f663d55ff55ba4e67727c63edf8ea473bcdbe5ecfa5294c5705ba80d',
    'outside140.py': 'd8b6a25a89df86f505d35233956c8c9b59e4cee6bd9e969413a5b573779d80ac',
    'capture160.py': '5b8ead3378171f174e69ca5dfa23852676944dfe14cae9331ca24aafd7af1fcd',
}
VIEWS = ('relative', 'relative_status', 'stable', 'stable_status')
KINDS = ('same', 'changed', 'new')


def recordings(root, package, hosts, objects, labels):
    """Use the exact inclusion rule of 140, sorted as in 160 and 168."""
    original = archive.azure(root, package)
    result = {}
    with archive.checked(root, package) as z:
        for path in sorted(z.namelist()):
            if archive.DELIMITER not in path:
                continue
            key = path.split(archive.DELIMITER, 1)[1]
            if key not in original:
                continue
            label = labels.setdefault(key, len(labels))
            check(label not in result)
            raw = z.read(path)
            entries = json.loads(raw.decode('utf-8-sig'))['Entries']
            seq = []
            for item, (method, _, status) in zip(entries, original[key], strict=True):
                url = urlsplit(item['RequestUri'])
                check(url.hostname and item['RequestMethod']==method and item['StatusCode']==status)
                host = hosts.setdefault(url.hostname, len(hosts))
                obj = objects.setdefault((host,url.path), len(objects))
                seq.append((method, host, obj, status))
            result[label] = (tuple(seq), sha256(raw).digest())
    check(result.keys()=={labels[k] for k in original})
    return result


def signals(seq, view):
    """The second yield belongs to the completed request. No total length."""
    check(view in VIEWS)
    hosts, objects = {}, {}
    for method, host, obj, status in seq:
        if view.startswith('relative'):
            obj = objects.setdefault((host,obj), len(objects))
            host = hosts.setdefault(host, len(hosts))
        yield 'intake', (method,host,obj)
        yield 'finished', status if view.endswith('_status') else None


class Node:
    def __init__(self):
        self.edges = {}
        self.support = set()


def build(library, view):
    """Add every prior task, including those absent in the current revision."""
    root = Node()
    for key, seq in library.items():
        node = root
        for kind, token in signals(seq, view):
            node = node.edges.setdefault((kind,token),Node())
            if kind=='intake':
                node.support.add(key)
    return root


def infer(index, seq, view):
    node = index
    for kind, token in signals(seq, view):
        if node is not None:
            node = node.edges.get((kind,token))
        if kind=='intake':
            yield frozenset(node.support) if node is not None else frozenset()


def outcomes(candidates, key, known):
    """Missing task is reported separately from losing a known one."""
    n = len(candidates)
    hit = key in candidates
    check(known or not hit)
    return dict(n=1, unique=int(n==1 and hit), wrong=int(n==1 and not hit),
                multiple=int(n>1), empty=int(n==0), retained=int(hit),
                known=int(known), lost=int(known and not hit),
                alternative=int(known and len(candidates-{key})==1))


def groups(kind):
    return ('all', kind, 'nonidentical') if kind!='same' else ('all', kind)


def score(root):
    check(all(digest(HERE/name)==value for name,value in PINS.items()))
    locked = read('sealed168')
    check(tuple(locked['names'])==('reserve','history','chosen'))
    traces = locked['external']['azure']
    full = read('score168')
    check(full['seal']==PINS['sealed168.json'])
    tally, usage, policy = (defaultdict(Counter) for _ in range(3))
    n = 0
    check(locked['pins']==observer.pins())
    for package in archive.PACKAGES:
        hosts, objects, labels = {}, {}, {}
        earlier = recordings(root,package+'prior',hosts,objects,labels)
        current = recordings(root,package,hosts,objects,labels)
        lib = {k:v[0] for k,v in earlier.items()}
        indices = {view:build(lib,view) for view in VIEWS}
        digests = {h for _,h in earlier.values()}
        for name,(seq,h) in current.items():
            known = name in lib
            kind = ('same' if h==earlier[name][1] else 'changed') if known else 'new'
            for cat in groups(kind):
                for key in (cat,package+'/'+cat):
                    usage[key].update(tasks=1, n=len(seq), elsewhere=int(kind!='same' and h in digests))
            for view in VIEWS:
                guesses = list(infer(indices[view],seq,view))
                check(len(guesses)==len(seq))
                for i, support in enumerate(guesses):
                    if i:
                        check(support.issubset(guesses[i-1]))
                    outcome = outcomes(support,name,known)
                    for cat in groups(kind):
                        for section in ('all','later' if i else 'first'):
                            tally[f'{view}/{cat}/{section}'].update(outcome)
                for cat in groups(kind):
                    tally[f'{view}/{cat}/tasks'].update(
                        n=1, correct_any=int(any(s=={name} for s in guesses)),
                        incorrect_any=int(any(len(s)==1 and name not in s for s in guesses)),
                        lost_any=int(known and name not in guesses[-1]))
            for condition,(_, *trace) in traces[n].items():
                masks = observer.recover(trace,3)[2]
                check(len(masks)==len(seq))
                for cat in groups(kind):
                    policy[condition+'/'+cat].update(tasks=1,n=len(seq),
                        quiet=masks.count(1), quiet_any=int(1 in masks),
                        excludes_quiet=sum(not m&1 for m in masks))
            n += 1
    check(n==len(traces)==654 and usage['all']['n']==3458)
    for k,row in tally.items():
        if k.endswith('/tasks'):
            continue
        check(row['n']==sum(row[key] for key in ('unique','wrong','multiple','empty')))
        check(row['known']==row['retained']+row['lost'])
    for condition in observer.MODES:
        ref = full['external'][condition]['azure']['chosen']
        row = policy[condition+'/all']
        for field,target in (('n','total'),('tasks','tasks'),('quiet','quiet'),('excludes_quiet','excluded')):
            check(row[field]==ref[target])
    return dict(pins=PINS, usage=usage, identification=tally, forecasts=policy,
                verified_task_purpose=None, incident_validation=None)


if __name__ == '__main__':
    save('reuse169',score(Path(sys.argv[1])),sys.argv[2:])
