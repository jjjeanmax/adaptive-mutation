"""Cross-process delivery at current, previous and common time limits."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib
from unittest.mock import patch

import live265b as trial
import score265 as prior
import score264 as ref
from score264 import t, a, HERE, check, MODES, earlier, run

DEST = HERE/'score265b.json'
LOCK = 'ae0b90f66deb35eb4b97aa68c154e3ba21e2ff9bb3d785a37c8ae9f592ef9526'
FIELDS = ('shared_pipe','shared_slot','active_slot','active_strict','active_shared')


def read():
    check(a.c.digest(trial.DEST)==LOCK and trial.LOCK==prior.LOCK)
    data = json.loads(zlib.decompress(b64decode(trial.DEST.read_bytes().strip(),validate=True)))
    check(data['pins']==trial.pins() and data['original_delivery'] is data['corporate'] is None)
    check(data['binary']==prior.read()['verified']['binary'])
    return data


def paired(r,q,old,prior_limits):
    common = min(*r[:2],r[3],*old[:2],old[3],*prior_limits,run.LIMIT)
    ok = 1<<q
    a = old[9]<common and old[-1]==ok
    b = r[9]<common and r[-1]==ok
    active = r[2]<r[9]<min(*r[:2],r[3],run.LIMIT) and r[-1]==ok
    strict = active and r[9]<min(*old[:2],*prior_limits)
    return dict(n=1,excluded=int(not r[-3]&ok),shared_pipe=int(a),shared_slot=int(b),
                active_slot=int(active),active_strict=int(strict),active_shared=int(b and active),
                gain=int(b and not a),loss=int(a and not b))


def comparison(data,labels,metrics,points):
    for i,mode,size,old,deadlines in prior.comparison(prior.read()['runs']):
        name = f'{mode}/{size}'
        key = f'{i}/{name}'
        rows = list(run.unpack(data['runs'].pop(key)))
        check([r[-3] for r in rows]==[x[-3] for x in old])
        per_phase = [Counter() for _ in range(6)]
        for row,v,limits,q in zip(rows,old,deadlines,labels[i],strict=True):
            per_phase[q].update(paired(row,q,v,limits))
            for variant,r in (('pipe',v),('slot',row)):
                part = points[name][variant]
                part['at_issue'].append(int(r[2]<r[4]<r[3]))
                part['at_count'].append(int(r[2]<r[9]<r[3]))
                part['early'].append(int(r[9]<=r[2]))
                part['sum'].append(r[3]-r[2])
                part['delivery'].append(r[7]-r[4])
        metrics[name].append(per_phase)
        yield i,mode,size,rows,[(*limits,r[0],r[1])
                                for limits,r in zip(deadlines,old,strict=True)]
    check(not data['runs'])


def score(root):
    data = read()
    labels = [[r[3] for r in ref.reference(rec)] for rec in a.ARCH.m.source(root)]
    metrics = defaultdict(list)
    points = defaultdict(lambda:defaultdict(lambda:defaultdict(list)))
    cpu = defaultdict(lambda:defaultdict(Counter))
    for k,v in data['cpu'].items():
        name = k.split('/',1)[1]
        for tag,(wall,proc) in zip(('before','measured','after'),v,strict=True):
            check(wall>0 and proc>=0)
            cpu[name][tag].update(wall_ns=wall,cpu_ns=proc)
    with patch.object(ref,'evidence',lambda:comparison(data,labels,metrics,points)):
        current = ref.score(root)
    overlap = {name:{k:{tag:sum(v) if tag in ('at_count','at_issue','early')
                         else earlier.prev.describe(v) for tag,v in seq.items()}
                     for k,seq in s.items()} for name,s in points.items()}
    paired_results = {}
    for key,runs in metrics.items():
        full = [line for line in runs if all(part['n'] for part in line)]
        check(len(full)==4)
        counts = {f:sum(all(5*r[f]>=4*r['n'] and 20*r['excluded']<=r['n'] for r in line)
                        for line in full) for f in FIELDS}
        total = Counter()
        for line in runs:
            for part in line:
                total.update(part)
        check(total['n']==6088 and total['shared_slot']==total['shared_pipe']+total['gain']-total['loss'])
        paired_results[key] = dict(total=total,passed=counts,details=runs)
    return current | dict(seal=LOCK,scorer=a.c.digest(Path(__file__)),paired=paired_results,
                          overlap=overlap,source=prior.LOCK,cpu=cpu)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
