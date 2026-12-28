"""Retrospective checks on matched version histories."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import version_score266 as score
from version_score266 import a, check, t, verify_or_write

DEST = t.HERE/'matched266.json'


def matching(root):
    check(a.c.digest(t.DEST)==score.LOCK)
    saved = json.loads(t.DEST.read_bytes())['records']
    tokens = score.dictionary(root)
    groups = defaultdict(lambda:defaultdict(Counter))
    first = Counter()
    for cohort,origin,p in t.pages(root):
        key = t.identity(p)
        records = saved.pop(key)
        warm = p['warm']
        ask = p['reasks'][0]
        codes = tokens.pop((origin,p['page_id']))
        old = warm['answer']
        fresh = ask.get('answer','')
        y,_ = score.reference(codes,fresh)
        seen = codes[1,50] in old
        cur = codes[2,50] in old
        check(not cur)
        visible,prior,count,*_ = records['full']
        first.update(n=1,visible_before=int(seen),old_answer=int(y==1),
                     old_repeated=int(seen and y==1),
                     new_delivery_old=int(y==1 and visible==2),
                     new_delivery_repeated=int(y==1 and visible==2 and seen))
        if not (y in (1,2) and visible==2 and count==1):
            continue
        service = (p['provider'],p['model'],p['format'])
        window = (*service,ask['offset'])
        for name,profile in (('shape',()),('format',(p['format'],)),('service',service),
                             ('interval',window),('session',(*window,cohort))):
            for part in ('all','main' if cohort in ('b2','b3') else 'earlier'):
                groups[part+'/'+name][profile][y] += 1
    out = {}
    for tag,cells in groups.items():
        total = sum(sum(c.values()) for c in cells.values())
        mixed = sum(bool(c[1] and c[2]) for c in cells.values())
        pairs = sum(min(c[1],c[2]) for c in cells.values())
        out[tag] = dict(n=total,distinct=len(cells),mixed=mixed,disjoint=pairs,
                        upper=total-pairs)
    check(not saved)
    return dict(pairs=out,first=first,source=score.LOCK,method=a.c.digest(Path(__file__)),
                retrospective=True,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,matching(Path(sys.argv[1])),len(sys.argv)==3))
