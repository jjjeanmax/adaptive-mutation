"""Audit changes in linked blocks without exporting times, raw requests, or keys."""
from collections import Counter
import sys
import json
from pathlib import Path
import score292 as t
from capture292 import a, check, HERE, verify_or_write

OUT = HERE/'trace292.json'


def inspect(folder):
    raw = json.loads(t.trial.OUT.read_bytes())
    totals = json.loads(t.OUT.read_bytes())
    check(a.c.digest(t.trial.OUT)==totals['forecast'])
    signals = []
    changes = Counter()
    potential = Counter()
    for part in a.PARTS:
        frame = f'{part}/both_bursts'
        bounds = Counter()
        for i,rec in enumerate(a.source(folder,part)):
            items = t.decode(raw['records'][f'{part}/{i}/both_bursts'])
            fixed,coupled,hint = t.s.evaluation(rec,part)[3]
            check(hint['n']==len(items))
            def shift(pos,phase):
                old,new = items[pos][1:3]
                return int(bool(old & (1<<phase)))-int(bool(new & (1<<phase)))
            for j,q in fixed:
                d = shift(j,q)
                bounds[q]+=d
                if d:
                    changes[f'{part}/q{q}/'+('added' if d>0 else 'removed')]+=1
                    if d>0:
                        signals.append(dict(part=part,known=True,q=q,after=items[j][2],
                                            before=items[j][1],proposal=items[j][7]))
            for ids,variants in coupled:
                outcomes = []
                for case in variants:
                    result = [0]*6
                    for j,q in zip(ids,case,strict=True):
                        result[q] += shift(j,q)
                    outcomes.append(result)
                for q,col in enumerate(zip(*outcomes,strict=True)):
                    bounds[q]+=max(col)
                    if max(col)>0:
                        potential[f'{part}/q{q}']+=max(col)
                        signals.append(dict(part=part,known=False,q=q,variants=variants,
                            increase=col,before=[items[j][1] for j in ids],
                            after=[items[j][2] for j in ids],proposal=[items[j][7] for j in ids]))
        check({str(q):v for q,v in bounds.items()}==totals['conditions'][frame]['methods']['both']['growth'])
    return dict(fixed=changes,possible=potential,details=signals,forecast=totals['forecast'])


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(verify_or_write(OUT,inspect(Path(sys.argv[1])),bool(sys.argv[2:])))
