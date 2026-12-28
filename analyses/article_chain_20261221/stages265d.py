"""Retrospective timing loss by step for the four complete runs, using sealed rows."""
from collections import Counter
import json
from pathlib import Path
import sys

import score265d as s

DEST = s.HERE/'stages265d.json'


def stages(x, limit):
    issued, arrive, probe, received, done = x[8], x[5], x[6], x[12], x[14]
    cut = min(*x[:4], x[7], limit, s.run.LIMIT)
    return (issued < cut, max(issued,arrive) < cut, max(issued,probe) < cut,
            bool(x[-1] and issued < received < cut),
            bool(x[-1] and issued < received and arrive < done < cut))


def report(root):
    data = json.loads(s.DEST.read_bytes())
    batches = iter(s.batches())
    out = {}
    names = ('issued','started','probe','received','done')
    for i,rec in enumerate(s.a.ARCH.m.source(root)):
        refs = s.reference(rec)
        for mode in s.MODES:
            for size in s.trial.SIZES:
                ii,m,k,rows,_,earlier = next(batches)
                s.check((i,mode,size)==(ii,m,k))
                key = f'{m}/{k}'
                cells = data['runs'][key][i]
                if not all(c.get('n') for c in cells):
                    continue
                total = out.setdefault(key,Counter())
                total.update(runs=1,n=len(refs),required=sum((4*c['n']+4)//5 for c in cells))
                parts = [Counter() for q in range(6)]
                for x,p,v in zip(rows,earlier,refs,strict=True):
                    q = v[3]
                    valid = stages(x,p)
                    s.check(sorted(valid,reverse=True)==list(valid))
                    for metric,hit in zip(names,valid,strict=True):
                        if hit:
                            parts[q][metric] += 1
                            if x[-4]==1<<q:
                                parts[q][metric+'_right'] += 1
                for c,z in zip(cells,parts,strict=True):
                    s.check(z['done_right']==c['strict'])
                    for metric in names:
                        z[metric+'_below'] = int(5*z[metric+'_right']<4*c['n'])
                    total.update(z)
    s.check(next(batches,None) is None and len(out)==4)
    for c in out.values():
        s.check((c['runs'],c['n'],c['required'])==(4,2311,1857))
    return dict(results=out,seal=s.LOCK,summary=s.a.c.digest(s.DEST),
                method=s.a.c.digest(Path(__file__)),retrospective=True)


if __name__ == '__main__':
    s.check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(s.t.verify_or_write(DEST,report(Path(sys.argv[1])),len(sys.argv)==3))
