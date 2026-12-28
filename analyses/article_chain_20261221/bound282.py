"""Descriptive finite bound by available content at the first assessment."""
from itertools import product
from pathlib import Path
import json
import sys
import score282bc as s
from capture282 import a, check, HERE, verify_or_write

DEST = HERE/'bound282.json'
SOURCE = '5bcb6fbb2d699c30ee713bfc58233036aecd22b444fcaf9fb9525ead3c74aaab'


def count():
    check(a.c.digest(s.DEST)==SOURCE)
    source = json.loads(s.DEST.read_bytes())['dependency']
    cells = list(source['cells'].values())
    rows = []
    sizes = [sum(v.get(str(i),0) for v in cells) for i in (1,2)]
    for masks in product((1,2,3),repeat=len(cells)):
        right,miss = [],[]
        for target in (1,2):
            tagged = [(m,v.get(str(target),0)) for m,v in zip(masks,cells,strict=True)]
            right.append(sum(n for m,n in tagged if m==target))
            miss.append(sum(n for m,n in tagged if not m&target))
        rows.append((masks,right,miss))
    ok = [r for r in rows if all(20*k<=n for k,n in zip(r[2],sizes,strict=True))]
    best = [max(row[1][i] for row in ok) for i in (0,1)]
    check(any(row[1]==best for row in ok))
    forced = max(sum(row[1]) for row in rows if 3 not in row[0])
    check(forced==source['ceiling'])
    return dict(pins={s.DEST.name:SOURCE,'code':a.c.digest(Path(__file__))},
                roles=['balance','inventory'],sizes=sizes,rules=len(rows),passing=len(ok),
                maximum_singletons=best,forced_correct=forced,
                simultaneous_pass=sum(all(5*k>=4*n for k,n in zip(row[1],sizes,strict=True))
                                      for row in ok),
                phases=None,corporate=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(DEST,count(),len(sys.argv)==2))
