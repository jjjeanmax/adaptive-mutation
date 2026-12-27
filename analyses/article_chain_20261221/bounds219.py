"""Descriptive bounds from fixed time stamps. No reordering, new timer, or predictions."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score219 as s
from score219 import check, digest, HERE, t, p, m, v, ACTIVE, LIMIT, metrics


def limits(b, own, paired, common, good):
    emit, ingress, binding, sampled, selected, ev, used = b[1],b[4],b[7],b[8],b[9],b[14],b[15]
    check(own==b[11] and common<=min(paired,own))
    d = Counter(n=1)
    if not good:
        return d
    d['correct'] += 1
    d['actual'] += int(used and selected<min(own,LIMIT))
    d['dual'] += int(ev==3)
    d['ready_first'] += int(ev==2)
    d['late_poll_empty'] += int(ev==0)
    d['issued_before_service'] += int(emit<ingress)
    for k,end in [('own',own),('pair',min(paired,own)),('common',common)]:
        end = min(end,LIMIT)
        # Replacing the links with zero delay cannot undo late issuance.
        d[k+'_issued'] += int(emit<end)
        d[k+'_both'] += int(max(emit,binding)<end)
        d[k+'_both_tied'] += int(max(emit,binding)==end)
        d[k+'_issued_after'] += int(emit>=end)
        d[k+'_binding_after'] += int(emit<end<=binding)
        d[k+'_issued_and_bound_no_use'] += int(max(emit,binding)<end and
                                              not (used and selected<end))
        d[k+'_hit'] += int(used and selected<end)
        check(d[k+'_hit']<=d[k+'_both']<=d[k+'_issued'])
    return d


def run(root):
    check(digest(HERE/'live219.json')==s.PIN)
    data = p.c.read('live219')
    totals = defaultdict(lambda:defaultdict(Counter))
    for i,rec in enumerate(m.ARCH.m.source(root)):
        groups = p.source(rec)[1]
        refs = metrics.old.prior.b.reference(rec)
        for j,mode in enumerate(v.MODES):
            name = f'r08b/{mode}/{i}/pair'
            sample = data['records'].pop(name)
            trace = t.unpack(sample['trace'])
            forecasts = {arm:metrics.old.unpack({'masks':sample['emitted'][arm]},len(refs))
                         for arm in ACTIVE}
            for g,((_,batch),row) in enumerate(zip(groups,trace,strict=True)):
                table = s.parse(row,2*i+j,g)
                common = min(x[11] for x in table.values())
                for arm in ACTIVE:
                    b = table[arm]
                    pair = table[s.PAIR[arm]][11]
                    for pos,_,_ in batch:
                        q = refs[pos][3]
                        d = limits(b,b[11],pair,common,forecasts[arm][pos]==1<<q)
                        totals[mode+'/'+arm]['all'].update(d)
                        totals[mode+'/'+arm][f'q{q}'].update(d)
    check(not data['records'])
    comparison = p.c.read('score219')
    check(comparison['capture']==s.PIN)
    for name,rows in totals.items():
        for phase,d in rows.items():
            prior = comparison['summary'][name][phase]
            check(d['actual']==prior['correct'] and d['pair_hit']==prior['strict']
                  and d['common_hit']==prior['common'] and d['n']==prior['n']
                  and d['correct']==prior['issued_correct'])
            for k in ('own','pair','common'):
                check(d['correct']==sum(d[k+key] for key in
                      ('_issued_after','_binding_after','_issued_and_bound_no_use','_hit')))
    return dict(raw=s.PIN,by_phase=totals)


if __name__=='__main__':
    t.save('bounds219',run(Path(sys.argv[1])),sys.argv[2:])
