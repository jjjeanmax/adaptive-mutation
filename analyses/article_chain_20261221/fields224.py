"""Audit only. Which additional fields would distinguish the critical pairs?"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import tarfile

import binding224 as x
from binding224 import HERE, a, check, verify_or_write

LOCK = 'e7a3689f6d4951be5facfa87b1bafceb697e342c8068fea76ba6614225e29273'
DEST = HERE/'fields224.json'
KEYS = ('status','method','target','path','bytes')


def differences(left,right):
    return tuple(field for field in KEYS if left[field]!=right[field])


def inspect(folder):
    src = json.loads(x.DEST.read_bytes())
    check(verify_or_write(x.DEST,src,False)==LOCK)
    blocks = src['focus']['order']['blocks']
    check(all(blocks==h['blocks'] for h in src['focus'].values()))
    records = a.source(folder,'r04')
    part = defaultdict(set)
    for rec in records:
        for name in ('clients','truth','events'):
            for r in rec[name]:
                tag = r['source'] if name=='events' else name
                part[tag].add(tuple(sorted(r)))
    result = Counter()
    changes = Counter()
    for i,left,right,lo,hi in blocks:
        rows = [e for _,_,e in a.ARCH.p.events(records[i]) if e['target']!='peer']
        diff = differences(rows[left],rows[right])
        result[','.join(diff) or 'identical'] += 1
        changes.update(diff)
    path = folder/'article2_r04_20261031T181813Z.tar.gz'
    shape = Counter()
    with tarfile.open(path,'r:gz') as arc:
        for entry in arc:
            if not entry.isfile():
                continue
            parent = Path(entry.name).parent.name
            shape[parent] += 1
            if parent=='labels':
                v = json.load(arc.extractfile(entry))
                check(isinstance(v,list) and all(type(y) is int and y in range(6) for y in v))
    return dict(pairs=len(blocks),by_fields=result,counts=changes,
                keys={k:sorted(v) for k,v in part.items()},files=shape,
                prior=LOCK,archive=a.R04,script=a.c.digest(Path(__file__)))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = inspect(Path(sys.argv[1]))
    print(result['by_fields'],result['counts'],verify_or_write(DEST,result,len(sys.argv)==3))
