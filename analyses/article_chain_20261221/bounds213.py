"""Bounds under tied time readings, no reassignment of the primary outcomes."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score213 as s
from score213 import check, digest, HERE, metrics, m, p, t, v


def classify(block,common,expected):
    hit = block[13] and expected
    return Counter(available=int(hit),ambiguous_own=int(hit and block[8]==block[9]),
                   ambiguous_common=int(hit and block[8]==common),
                   lower_own=int(hit and block[8]<block[9]),
                   upper_own=int(hit and block[8]<=block[9]),
                   lower_common=int(hit and block[8]<common),
                   upper_common=int(hit and block[8]<=common))


def limits(left,right,key):
    return [right['lower_'+key]-left['upper_'+key],
            right['upper_'+key]-left['lower_'+key]]


def run(root):
    check(digest(HERE/'live213.json')==s.PIN)
    data = p.c.read('live213')
    report = p.c.read('score213')
    check(report['capture']==s.PIN and report['score']==digest(HERE/'score213.py'))
    totals = defaultdict(lambda:defaultdict(Counter))
    runs = defaultdict(list)
    job = 0
    for i,rec in enumerate(m.ARCH.m.source(root)):
        groups = p.source(rec)[1]
        refs = metrics.old.prior.b.reference(rec)
        for mode in v.MODES:
            key = f'r08b/{mode}/{i}/pair'
            sample = data['records'].pop(key)
            forecast = metrics.old.unpack({'masks':sample['emitted']['pipe']},len(refs))
            per = defaultdict(Counter)
            for g,((_,batch),row) in enumerate(zip(groups,t.unpack(sample['trace']),strict=True)):
                table = s.parse(row,job,g)
                common = min(b[9] for b in table.values())
                for j,_,_ in batch:
                    q = refs[j][3]
                    for arm in s.ARMS[1:]:
                        record = classify(table[arm],common,forecast[j]==1<<q)
                        per[arm].update(record)
                        for tag in ('all','q'+str(q)):
                            totals[mode+'/'+arm][tag].update(record)
            runs[mode].append({k:limits(per['pipe'],per['parallel'],k) for k in ('own','common')})
            job += 1
    check(job==24 and not data['records'])
    for label,rows in totals.items():
        for tag,stats in rows.items():
            raw = report['summary'][label][tag]
            check(stats['lower_own']==raw['correct'] and stats['lower_common']==raw['common'])
            check(stats['upper_own']==stats['available']==raw['correct']+raw['tied_correct'])
            check(stats['upper_common']==raw['common']+stats['ambiguous_common'])
    bounds = {mode:{k:limits(totals[mode+'/pipe']['all'],totals[mode+'/parallel']['all'],k)
                    for k in ('own','common')} for mode in v.MODES}
    return dict(capture=s.PIN,score=digest(HERE/'score213.json'),by_run=runs,
                by_phase=totals,delta=bounds)


if __name__=='__main__':
    t.save('bounds213',run(Path(sys.argv[1])),sys.argv[2:])
