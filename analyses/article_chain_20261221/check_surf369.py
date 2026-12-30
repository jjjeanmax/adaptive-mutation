"""An independent small reference for the overlap and alignment counts."""
import polars as pl
from surf369 import scan

def check(rows):
    df = pl.DataFrame({
        "id": list(range(len(rows))),
        "node": [n for n, s, e in rows],
        "start_date": [s*10**9 for n, s, e in rows],
        "end_date": [e*10**9 for n, s, e in rows],
    }).with_columns(pl.col('start_date','end_date').cast(pl.Datetime('ns')))
    result = scan(df)
    counts = dict.fromkeys(('same_second', 'ambiguous', 'prior_live', 'starts_inside',
                            'start_pairs', 'ended_at_start', 'whole_window', 'beyond_grid'), 0)
    for i, (n, s, e) in enumerate(rows):
        others = [(a,b) for j,(m,a,b) in enumerate(rows) if i!=j and m==n]
        active = sum(a<=s<b for a,b in others)
        counts['same_second'] += any(a==s for a,b in others)
        counts['ambiguous'] += active>0
        counts['prior_live'] += any(a<s<b for a,b in others)
        counts['starts_inside'] += any(s<a<e for a,b in others)
        counts['start_pairs'] += active
        counts['ended_at_start'] += any(b==s for a,b in others)
        counts['whole_window'] += e-s<30
        counts['beyond_grid'] += all(t%30 for t in range(s,e))
    for k,v in counts.items():
        if v != result[k]:
            raise AssertionError((k,v,result[k]))

if __name__ == '__main__':
    check([('n',0,30),('n',30,31),('n',30,60),('n',30,60),
           ('n',2,60),('n',1,30),('m',0,60),('m',60,65)])
    check([('n'+str(j%3), i, i+1+j) for i in range(0,100,3) for j in range(0,70,7)])
    print('Two reference sets agree on all eight counters')
