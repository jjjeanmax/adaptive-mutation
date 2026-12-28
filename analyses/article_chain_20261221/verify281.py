"""Public consistency checks. Never infer archive ground truth from predictions."""
from collections import Counter, defaultdict
from pathlib import Path
import json

import score281d as final
from score281d import ARMS, a, b, control, f, study, HERE, check


def load(path, seal):
    check(a.c.digest(path)==seal)
    return json.loads(path.read_bytes())


def metrics(rows):
    counts = Counter()
    for before, after, seen in rows:
        counts.update(n=1, recovered=seen, changed=int(before!=after),
                      **{'original/ambiguous':int(before.bit_count()>1),
                         'next/ambiguous':int(after.bit_count()>1)})
    return counts


def verify():
    doc = load(study.DEST, final.LOCK)
    scored = load(final.DEST, '6d321172fadfadcb01f4f276b517b39b238921c3737a335b073a7955b8b3bdee')
    check(doc['pins']==study.pins() and scored['pins']['forecasts']==final.LOCK)
    check(doc['corporate'] is None and doc['delivery'] is None)
    check(scored['corporate'] is None and scored['delivery'] is None)
    previous = load(control.DEST, study.c.CONTROL)
    for k,item in doc['control'].items():
        old, new, used = study.unpack(item)
        expected = bytes(x[5] for x in control.unpack(previous['normal'].pop(k),7))
        check(old==expected and len(new)==675)
        check(sum(allocation==1 for allocation in new)==scored['control']['cases'][k]['correct'])
        check(sum(not allocation & 1 for allocation in new)==scored['control']['cases'][k]['excluded'])
        check(sum(used)==scored['control']['cases'][k]['activated'])
    check(not previous['normal'])
    aggregate = defaultdict(Counter)
    for mode in b.MODES:
        rows = []
        for i in range(12):
            before, after, used = study.unpack(doc['records'].pop(f'{i}/{mode}'))
            if mode=='clean':
                baseline = control.unpack(previous['records'][f'{i}/clean'],4)
                check(before==bytes(x[2] for x in baseline))
            rows.extend(zip(before, after, used, strict=True))
        check(len(rows)==6088)
        counts = metrics(rows)
        aggregate[mode.partition('/')[0]].update(counts)
        for view in ('primary','ordered'):
            scored_mode = scored['by_mode'][view][mode]
            check(all(scored_mode['all'][key]==n for key,n in counts.items()))
            check(sum(scored_mode[f'q{q}']['n'] for q in range(6))==len(rows))
            check(len(scored['runs'][view][mode])==4)
            for name in ARMS:
                check(scored_mode['gates'][name]==sum(
                    r[name] for r in scored['runs'][view][mode].values()))
            for field in ('all','first'):
                c = scored_mode[field]
                check(c['original/correct']+c['added']
                      -c['lost']==c['next/correct'])
    check(not doc['records'])
    for group,counts in aggregate.items():
        for view in ('primary','ordered'):
            total = scored['totals'][view][group]['all']
            check(all(total[key]==n for key,n in counts.items()))
    print('Compared', sum(v['n'] for v in aggregate.values()),'paired outputs and',
          scored['control']['total']['n'],'routine readings. Archive labels not verified.')


if __name__ == '__main__':
    verify()
