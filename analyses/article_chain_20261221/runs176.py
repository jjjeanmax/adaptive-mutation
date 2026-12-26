"""Show how a pooled threshold depends on the exact twelve existing runs."""
from pathlib import Path
import sys
import score176b as b
from score176b import c, digest, check, HERE, save, MODES


def passes(row):
    return bool(row) and all(5*r >= 4*n and 20*e <= n and n>0 for n,r,e in row.values())


def reduce_runs(data, ids):
    result = {}
    for i in ids:
        for q,(n,r,e) in data[str(i)].items():
            past = result.setdefault(q,[0,0,0])
            result[q] = [past[0]+n,past[1]+r,past[2]+e]
    return result


def audit():
    b.forecasts()
    check(digest(HERE/'score176b.json')=='8d8ed4493c32a578af289f2ba9a0d8b87a66f41fd2212d78ed99aa026a59f931')
    source = c.read('score176b')
    check(source['seal']==b.PIN)
    result = {}
    for variant in ('base','both','resilient','repeat'):
        group = {}
        for mode in MODES:
            key = mode+'/'+variant
            data = {}
            for i in range(12):
                rows = source['runs'][f'{i}/{key}']
                data[str(i)] = {q:[x['total'],x['right'],x['excluded']]
                                for q,x in rows.items() if q!='all'}
            all_rows = reduce_runs(data,range(12))
            check(len(all_rows)==6 and sum(n for n,_,_ in all_rows.values())==6088)
            for q,row in all_rows.items():
                check(row==[source['scores'][key][q][f] for f in ('total','right','excluded')])
            without = {str(i):reduce_runs(data,[j for j in range(12) if j!=i]) for i in range(12)}
            group[mode] = dict(pooled=all_rows,records=data,without=without,
                               full=sorted(k for k,d in data.items() if len(d)==6),
                               passed=sorted(k for k,d in data.items() if passes(d)),
                               sensitive=sorted(k for k,d in without.items() if len(d)!=6 or not passes(d)))
        x,y = (group[m] for m in MODES)
        check(x['full']==y['full'])
        ids = set(x['passed'])&set(y['passed'])
        result[variant]=dict(modes=group,both=sorted(ids),both_full=sorted(ids&set(x['full'])))
    return result


if __name__=='__main__':
    save('runs176',audit(),sys.argv[1:])
