"""Conditional changes to q1 only, relative to each projection's own baseline."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture220f as f
from capture220f import d, c, check, HERE, verify_or_write
from score220d import count, metrics

LOCK = 'f0b564ed95706a4e9a2d4d1ca9f1342286c5ca8cd28938ac009e70a21f0bfe0d'


def score(folder,root):
    seal,jobs = f.freeze(folder,root)
    check(verify_or_write(f.SEAL,seal,False)==LOCK)
    dropped = Counter()
    cells = defaultdict(Counter)
    fam = defaultdict(set)
    for part in d.PARTS:
        for i,rec in enumerate(d.cases(folder,root,part)):
            if part=='r08b':
                refs = metrics.old.prior.b.reference(rec)
                labels = [r[3] for r in refs]
                first = metrics.old.prior.b.firsts(rec,refs)
                cases = c.prior.CASES
            else:
                _,labels,missing = c.ARCH.frozen.c.model.w.p.assigned(rec)
                dropped[part] += missing
                first,cases = {},('pair',)
            for mode in c.v.MODES:
                for case in cases:
                    rows = jobs.pop(f'{part}/{mode}/{i}/{case}')
                    for j,((b,v),y) in enumerate(zip(rows,labels,strict=True)):
                        check(b==v or (v==2 and b&2 and b.bit_count()>1))
                        tags = ['all',f'q{y}']
                        if j in first:
                            tags.append(f'first_q{y}')
                        for tag in tags:
                            key = f'{part}/{mode}/{case}/{tag}'
                            count(cells[key],v,b,y)
                            cells[key]['changed'] += b!=v
                            fam[key,'all'].add(rec['family'])
                            if b!=v:
                                t = 'helped' if y==1 else ('hurt' if b&(1<<y) else 'excluded_already')
                                fam[key,t].add(rec['family'])
    check(not jobs and dropped=={'test':314})
    for key,v in cells.items():
        check(v['lost']==v['repaired']==0)
        for t in ('all','helped','hurt','excluded_already'):
            v['families_'+t] = len(fam[key,t])
    return dict(seal=LOCK,script=c.digest(Path(__file__)),rows=cells,omitted=dropped,
                corporate=None,live=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    result = score(*map(Path,sys.argv[1:3]))
    print(verify_or_write(HERE/'score220f.json',result,len(sys.argv)==4))
