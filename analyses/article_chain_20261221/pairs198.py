"""Post hoc re-pairing as in 183. The observer never sees the join keys."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import pairs183 as earlier
import score198 as s
from score198 import check, c, saved, save, digest, HERE, unpack, project


def both(pred, left, right, q, worst):
    return int(all(pred[left][i]==1 and pred[right][i]==1<<q
                   for i in range(1+int(worst))))


def audit(root):
    check(digest(HERE/'sealed198.json')==s.SEAL and digest(HERE/'sealed197b.json')==s.p.BASE)
    frozen = c.read('sealed198')['records']
    old = c.read('sealed197b')['records']
    cells = defaultdict(Counter)
    for i,tag,groups,tape,refs,matched,missing in saved.verified(root):
        if not tag.endswith('/256') or tag.startswith('clean/'):
            continue
        mode = tag.split('/')[0]
        record = f'{mode}/{i}'
        a,b = (unpack({'masks':v},len(refs)) for v in old.pop(record)['columns'])
        arm = frozen.pop(record)['arms']['paired']
        raw = list(zip(a,b,strict=True))
        pred = list(project(a,b,arm))
        for view in earlier.VIEWS:
            seen = set()
            for (q,_,sig),(ll,rr) in earlier.strata(refs,view).items():
                for x,y in earlier.align(refs,ll,rr,view=='near'):
                    check(x not in seen and y not in seen)
                    seen.update((x,y))
                    for target in ('all',f'q{q}',f'q{q}/{sig[2]}'):
                        cell = cells[f'{mode}/{view}/{target}']
                        cell.update(n=1,selected=int(arm[x]=='1' or arm[y]=='1'),
                                    base=both(raw,x,y,q,False),truthful=both(pred,x,y,q,False),
                                    base_worst=both(raw,x,y,q,True),worst=both(pred,x,y,q,True))
    check(not frozen and not old)
    for mode in ('single','bursts'):
        check(cells[mode+'/legacy/all']['n']==328)
        check(cells[mode+'/inside/q2/POST']['n']==203)
        check(cells[mode+'/inside/q4/POST']['n']==20)
    return dict(counts=cells,seal=s.SEAL,deadline=None)


if __name__ == '__main__':
    save('pairs198',audit(Path(sys.argv[1])),sys.argv[2:])
