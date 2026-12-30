"""Only after sealing predictions. Keep mechanism and outcome distinct."""
from collections import Counter, defaultdict
from itertools import product


def check(ok):
    if not ok:
        raise ValueError('incomplete or inconsistent matched comparison')


def outcome(pair, expected):
    control, observed = pair
    check(control == observed)
    value,(settled,edge) = observed
    check(value == expected)
    if (settled,edge) == (expected,None):
        return 0
    check((settled,edge) == (None,expected))
    return 3


def score(rows,receipts,arms):
    check(len(rows)==len(receipts)==2304)
    summary = defaultdict(lambda:defaultdict(Counter))
    support = defaultdict(Counter)
    paired = defaultdict(Counter)
    cells = Counter()
    clocks = defaultdict(list)
    for row,pair in zip(rows,receipts):
        p,view,pause,key,first,control,watched,at_call,masks,item,change,at = row
        q = outcome(pair,10000+p)
        o = ('SCHEDULE','RESPONSE').index(item)
        h = ('SETTLED','EXTENDED').index(change)
        cells[p,view,pause,o,h,q] += 1
        check(len(masks)==len(arms))
        check(masks[1:4] == (1<<(3*o),1<<(3*h),(1<<(3*o)) | (1<<(3*h))))
        check(masks[4:6] == (9,9) and masks[6] & 9 == 9)
        check(masks[0] in (None,8) and (view=='full' or masks[0] is None))
        check(1<=at_call<=63 and first in (0,1))
        c0,c1,c2 = control
        x0,x1,x2 = watched
        check(c0<=c1<=c2 and x0<=x1<=x2 and x1<=at)
        own = at-x1 < 250_000_000 and at < x2
        strict = own and at-x1 < c2-c1 and at-x0 < c2-c0
        for field,value in [('delivery',at-x1),('control',c2-c1),
                            ('instrumented',x2-x1),('full_margin',c2-c0-(at-x0))]:
            clocks[f'{pause}ms/{field}'].append(value)
        support[key,item,change][q] += 1
        paired[p,view,pause,key,item,change,at_call,masks][q] += 1
        history = 'stable' if 3*h==q else 'switched'
        lineage = 'aligned' if 3*o==q else 'crossed'
        # Record all denominators, including late delivery and abstention.
        groups = ('all',f'q{q}',view,f'{pause}ms',history,lineage,
                  f'{history}/{lineage}',f'{view}/q{q}',f'{pause}ms/q{q}',
                  f'{view}/{pause}ms/q{q}')
        for arm,m in zip((*arms,'call369'),(*masks,at_call)):
            check(m is None or type(m) is int and 1<=m<=63)
            exact = m==1<<q
            excluded = m is not None and not (m & (1<<q))
            singleton = m is not None and m.bit_count()==1
            early = arm!='call369'
            stats = dict(n=1,exact=int(exact),absent=int(m is None),
                         multiple=int(m is not None and not singleton),
                         wrong=int(singleton and not exact),excluded=int(excluded),
                         own=int(early and exact and own),strict=int(early and exact and strict))
            for group in groups:
                summary[group][arm].update(stats)
    expected = set(product(range(48),('full','lost401','resumed'),range(2),
                           range(2),range(2),(0,3)))
    check(set(cells)==expected and set(cells.values())=={1})
    check(all(c=={0:1,3:1} for c in paired.values()) and len(paired)==1152)
    ceiling = sum(max(c.values()) for c in support.values())
    check(ceiling==len(rows)//2)
    return dict(all=summary.pop('all'),by=summary,matched=len(paired),classes=len(support),
                ceiling=ceiling,clock_ns={k:quantiles(v) for k,v in clocks.items()})


def quantiles(values):
    data = sorted(values)
    n = len(data)
    return dict(n=n,median_lower=data[(n-1)//2],p95=data[(95*n-1)//100],
                minimum=data[0],maximum=data[-1],nonpositive=sum(x<=0 for x in data))
