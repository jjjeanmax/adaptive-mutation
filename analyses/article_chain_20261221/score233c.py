"""Audit only. Compare independent row perturbations, not a corrupted trajectory."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture233c as cap
from capture233c import HERE, a, check, t, f, verify_or_write
import score233b as prev

LOCK = '1ab0a103f69c138fda10886292bd6a11a1e8b5de031c540490a42d4381b8f39a'
DEST = HERE/'score233c.json'


def effect(x,y,bit):
    possible = bool(y)
    y = y or x
    return dict(n=1, eligible=int(possible), changed=int(x!=y),
                correct=int(x==bit), wrong_key_correct=int(y==bit),
                union_correct=int((x|y)==bit), excluded=int(not x&bit),
                wrong_key_excluded=int(not y&bit), union_excluded=int(not (x|y)&bit),
                new_excluded=int(bool(x&bit) and not y&bit),
                retained_correct=int(x==y==bit), lost=int(x==bit and x!=y),
                repaired=int(not x&bit and bool(y&bit)))


def pair(u,v,q):
    x,m = u
    y,n = v
    bit = 1<<q
    a1,a2 = m or x,n or y
    good = x==1 and y==bit
    remains = good and a1==1 and a2==bit
    return dict(n=1,eligible=int(bool(m and n)),correct=int(good),
                retained_correct=int(remains),lost=int(good and not remains),
                new_excluded=int(bool((x&1 and not a1&1) or (y&bit and not a2&bit))),
                union_correct=int((x|a1)==1 and (y|a2)==bit))


def load():
    src = json.loads(cap.DEST.read_bytes())
    check(verify_or_write(cap.DEST,src,False)==LOCK and src['pins']==cap.pins())
    return src['records']


def audit(root):
    data = load()
    previous = prev.load()
    summary = json.loads(prev.DEST.read_bytes())
    check(summary['records']==cap.PREV and summary['script']==a.c.digest(HERE/'score233b.py'))
    results = defaultdict(lambda:defaultdict(Counter))
    runs = defaultdict(list)
    for i,rec in enumerate(f.m.source(root)):
        refs = t.prior.reference(rec)
        pairs,first = t.prior.groups(refs)
        for mode in cap.z.MODES:
            key = f'{i}/{mode}'
            capture = cap.decode(data.pop(key))
            log = previous[key+'/0/65536/0/portable'][0]
            standard = [tuple(row[3:5]) for _,g in log for row in g]
            check([x[:2] for x in capture]==standard and len(refs)==len(capture))
            for idx,cut in enumerate(('main','fixed')):
                name = mode+'/'+cut
                cells = results[name]
                run = [Counter() for q in range(6)]
                vals = [(r[idx],r[idx+2]) for r in capture]
                for j,((x,y),ref) in enumerate(zip(vals,refs,strict=True)):
                    q = ref[3]
                    row = effect(x,y,1<<q)
                    cells['all'].update(row)
                    cells[f'q{q}'].update(row)
                    run[q].update(row)
                    if j in first:
                        cells['first'].update(row)
                for q,left,right,_ in pairs:
                    row = pair(vals[left],vals[right],q)
                    cells['pairs'].update(row)
                    cells[f'pairs_q{q}'].update(row)
                    if row['eligible']:
                        cells['both'].update(row)
                        cells[f'both_q{q}'].update(row)
                runs[name].append(run)
    check(not data)
    for name,g in results.items():
        mode,cut = name.split('/')
        p = summary['stats'][f'{mode}/0/65536/0/portable/{cut}']
        for k in ('all','first',*(f'q{q}' for q in range(6))):
            check(all(g[k][field]==p[k][field] for field in ('n','correct','excluded')))
        check(g['pairs']['n']==524 and g['pairs']['correct']==p['pair']['correct'])
        for arm in ('','wrong_key_','union_'):
            g[arm+'passed'] = [q for q in range(6) if prev.passed(
                g[f'q{q}']['n'],g[f'q{q}'][arm+'correct'],g[f'q{q}'][arm+'excluded'])]
    return dict(records=LOCK,script=a.c.digest(Path(__file__)),stats=results,runs=runs,
                corporate=None,timely=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,audit(Path(sys.argv[1])),len(sys.argv)==3))
