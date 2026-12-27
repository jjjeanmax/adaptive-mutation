"""Post-hoc separation of group size, execution rank and clocks. No classification."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import score250 as p
from score250 import HERE, check, MODES, SIZES, GAP, digest, median2

OUT = HERE/'position250.json'


def identify(n,j,rev):
    check(1<=n<=3 and 0<=j<n and rev in (0,1))
    rank = n-j if rev else j+1
    return f'{n}/{rank}'


def audit(root):
    d = p.sealed()['records']
    old = p.s.sealed()['records']
    prior = p.s.s.load()['records']
    saved = json.loads(p.OUT.read_bytes())
    check(saved['records']==digest(p.x.OUT) and
          saved['prior']==[digest(p.s.x.u.OUT),digest(p.s.x.OUT)])
    bins = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(lambda:defaultdict(list))
    for i,rec in enumerate(p.s.x.u.h.old.h.f.m.source(root)):
        refs = p.s.s.r.old.reference(rec)
        for mode in MODES:
            for rev in range(2):
                for size in SIZES:
                    tag = f'{mode}/{rev}/{size}'
                    key = f'{i}/{tag}/'
                    trace = d[key+'group'][0]
                    before = p.s.historical(prior,key,[rows for _,_,rows in trace])
                    controls = [[r[8] for _,_,rows in v[key+k][0] for r in rows]
                                for v in (d,old) for k in ('plain','split')]
                    limits = list(zip(*controls,before,strict=True))
                    j = 0
                    for sent,_,rows in trace:
                        for index,z in enumerate(rows):
                            rank = identify(len(rows),index,rev)
                            local,limit = min(limits[j][:2]),min(limits[j])
                            bit = 1<<refs[j][3]
                            own = z[10] and z[11]==bit and 0<sent<z[8] and z[9]<GAP
                            vals = dict(n=1,own=int(own),local=int(own and sent<local),
                                  strict=int(own and sent<limit),miss=int(own and sent>=local),
                                  miss_strict=int(own and sent>=limit))
                            for part in ('all',rank):
                                bins[tag][part].update(vals)
                                delays[tag][part].append(sent)
                            j += 1
                    check(j==len(refs)==len(limits))
    for tag,stats in bins.items():
        total = stats['all']
        for k in ('n','own','local','strict'):
            check(total[k]==saved['timing'][tag+'/group']['all'][k])
        check(sum((v for a,v in stats.items() if a!='all'),Counter())==total)
        for rank,c in stats.items():
            check(c['miss']==c['own']-c['local'] and c['miss_strict']==c['own']-c['strict'])
            c['median2_ns'] = median2(delays[tag][rank])
    return dict(records=saved['records'],retrospective=True,timing=bins)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(p.s.s.r.verify_or_write(OUT,audit(Path(sys.argv[1])),len(sys.argv)==3))
