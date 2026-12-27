"""Separate retrospective view by simultaneous requests, never used for forecasting."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score219 as s
from score219 import check, digest, HERE, t, p, m, v, ACTIVE, LIMIT, metrics


def category(batch):
    if len(batch)==1:
        return 'solo'
    lanes = {field.query.before for _,field,_ in batch}
    return 'distinct' if len(lanes)==len(batch) else 'shared'


def audit(root):
    check(digest(HERE/'live219.json')==s.PIN)
    data = p.c.read('live219')
    totals = defaultdict(Counter)
    for i,rec in enumerate(m.ARCH.m.source(root)):
        groups = p.source(rec)[1]
        refs = metrics.old.prior.b.reference(rec)
        for j,mode in enumerate(v.MODES):
            name = f'r08b/{mode}/{i}/pair'
            sample = data['records'].pop(name)
            trace = t.unpack(sample['trace'])
            lost = tuple(m.ARCH.m.losses(len(refs),mode,i))
            forecasts = {arm:metrics.old.unpack({'masks':sample['emitted'][arm]},len(refs))
                         for arm in ACTIVE}
            for g,((_,batch),row) in enumerate(zip(groups,trace,strict=True)):
                table = s.parse(row,2*i+j,g)
                limit = min(LIMIT,*(x[11] for x in table.values()))
                kind = category(batch)
                for arm in ACTIVE:
                    b = table[arm]
                    for pos,_,_ in batch:
                        q = refs[pos][3]
                        good = forecasts[arm][pos]==1<<q
                        hit = good and b[15] and b[9]<min(b[11],LIMIT)
                        stats = dict(n=1,good=int(good),issued=int(good and b[1]<limit),
                                     own_issued=int(good and b[1]<min(b[11],LIMIT)),
                                     correct=int(hit),common=int(hit and b[9]<limit),
                                     dual_ok=int(good and b[14]==3),
                                     sent_before_made_dual=int(good and b[14]==3 and b[2]<b[6]))
                        groups_seen = ['all',kind]
                        if kind=='solo' and lost[pos]:
                            groups_seen.append('hidden')
                        for family in groups_seen:
                            for key in ('all',f'q{q}'):
                                totals[f'{mode}/{arm}/{family}/{key}'].update(stats)
    check(not data['records'])
    summary = p.c.read('score219')['summary']
    for label,record in summary.items():
        for tag in ('all','q1'):
            base = totals[f'{label}/all/{tag}']
            check(sum((totals[f'{label}/{kind}/{tag}'] for kind in ('solo','distinct','shared')),
                      Counter())==base)
            for k in ('n','correct','common'):
                check(base[k]==record[tag][k])
    return dict(raw=s.PIN,by_group=totals)


if __name__=='__main__':
    t.save('groups219',audit(Path(sys.argv[1])),sys.argv[2:])
