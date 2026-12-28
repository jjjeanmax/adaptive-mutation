"""Known routine purpose, all rows including missing evidence stay scored."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import capture281e as f
from capture281e import HERE, a, base, check, control, verify_or_write

LOCK = '80c42e8825ac6bb6429b5c5871358553a69fd3b88820804e990759f167158640'
DEST = HERE/'score281e.json'


def cycles(jobs):
    for job in jobs:
        n = 0
        for verb, _, _, code, _ in job['events']:
            if verb=='POST' and code==200:
                n += 1
            if verb=='GET':
                check(n in (1,2))
                yield n
        check(n==job['cycles'])


def score():
    check(a.c.digest(f.DEST)==LOCK)
    doc = json.loads(f.DEST.read_bytes())
    check(doc['pins']==f.pins())
    prior = json.loads(control.DEST.read_bytes())['normal']
    sequence = list(cycles(json.loads(control.old.SOURCE.read_bytes())['runs']))
    check(Counter(sequence)=={1:450,2:225})
    cells = {}
    totals = defaultdict(lambda:defaultdict(Counter))
    for k,item in doc['records'].items():
        source,mode,step = k.split('/')
        matched = control.unpack(prior['reason/'+step],len(control.FIELDS))
        by_cycle = defaultdict(Counter)
        for cycle, old, new, used, earlier in zip(sequence,*base.unpack(item),matched,strict=True):
            point = Counter(n=1,active=used,changed=int(new!=old),
                            added=int(new==1 and old!=1), lost=int(old==1 and new!=1),
                            new_exclusions=int(bool(old&1) and not new&1),
                            old_excluded=int(not old&1), excluded=int(not new&1),
                            old_correct=int(old==1),correct=int(new==1),
                            ambiguous=int(new.bit_count()>1),
                            different_vs_intact=int(new!=earlier[5]))
            for part in ('all',str(cycle)):
                by_cycle[part].update(point)
        cells[k] = by_cycle
        group = totals[source+'/'+mode]
        for part,values in by_cycle.items():
            group[part].update(values)
        c = by_cycle['all']
        group['all']['passes'] += 5*c['correct']>=4*c['n'] and 20*c['excluded']<=c['n']
    check(len(cells)==45)
    return dict(pins=dict(forecasts=LOCK,scorer=a.c.digest(Path(__file__))),
                cells=cells,totals=totals,corporate=None,delivery=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(DEST, score(), len(sys.argv)==2))
