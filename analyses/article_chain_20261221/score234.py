"""Join frozen forecasts to the historical labels after the fact."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys

import capture234 as h
from capture234 import HERE,a,check,t,f,verify_or_write,MODES,NAMES
from score233 import passed

DEST = HERE/'score234.json'
LOCK = '8c2fd5c3b58bd39e8e322bb21dc7546ffb7e89af902f438033a2c76582bbf1c9'


def load():
    d = json.loads(h.DEST.read_bytes())
    check(verify_or_write(h.DEST,d,False)==LOCK and d['pins']==h.pins() and d['arms']==list(NAMES))
    return d['records']


def unit(x,y,q):
    b = 1<<q
    return dict(n=1,correct=int(y==b),excluded=int(not y&b),
                changed=int(x!=y),gain=int(x!=b and y==b),lost=int(x==b and y!=b),
                extra=int(bool(x&b) and not y&b),repaired=int(not x&b and bool(y&b)))


def passes(rows):
    return [i for i,v in enumerate(rows) if passed(v['n'],v['correct'],v['excluded'])]


def score(root):
    data = load()
    stats = defaultdict(lambda:defaultdict(Counter))
    runs = defaultdict(list)
    for i,rec in enumerate(f.m.source(root)):
        refs = t.prior.reference(rec)
        pairs,first = t.prior.groups(refs)
        for mode in MODES:
            for arm in NAMES:
                rows = h.decode(data.pop(f'{i}/{mode}/{arm}'))
                if arm=='original':
                    original = rows
                for pos,cut in enumerate(('main','fixed')):
                    k = f'{mode}/{arm}/{cut}'
                    cells = stats[k]
                    run = [Counter() for q in range(6)]
                    for j,(r,b,v) in enumerate(zip(refs,original,rows,strict=True)):
                        q = r[3]
                        tags = ['all',f'q{q}','edge' if r[5] else 'interior',
                                f'edge_q{q}' if r[5] else f'inside_q{q}']
                        if not r[5] and q==1 and r[7]>0 and rec['truth'][r[7]-1]['state']==4:
                            tags.append('back')
                        if j in first:
                            tags.extend(('first',f'first_q{q}'))
                        counts = unit(b[pos],v[pos],q)
                        run[q].update(counts)
                        for tag in tags:
                            cells[tag].update(counts)
                    for q,l,r,_ in pairs:
                        def good(vals):
                            return vals[l][pos]==1 and vals[r][pos]==1<<q
                        old,new = good(original),good(rows)
                        for tag in ('pairs',f'pairs_q{q}'):
                            cells[tag].update(n=1,correct=int(new),gain=int(new and not old),
                                              lost=int(old and not new))
                    runs[k].append(run)
    check(not data)
    summary = {}
    for k,g in stats.items():
        check((g['all']['n'],g['pairs']['n'],g['first']['n'])==(6088,524,93))
        full = {i:passes(r) for i,r in enumerate(runs[k]) if all(x['n'] for x in r)}
        check(len(full)==4)
        summary[k] = dict(passes=passes([g[f'q{i}'] for i in range(6)]),
                          full=full,full_pass=sum(len(p)==6 for p in full.values()),
                          promising=(g['inside_q1']['gain']>g['inside_q1']['lost']
                            and g['all']['extra']==g['q1']['extra']
                            and g['pairs']['gain']>=g['pairs']['lost']
                            and g['first']['gain']>=g['first']['lost']))
    return dict(locked=LOCK,script=a.c.digest(Path(__file__)),stats=stats,runs=runs,
                summary=summary,corporate=None,timely=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
