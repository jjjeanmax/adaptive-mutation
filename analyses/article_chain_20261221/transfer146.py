"""Retrospective transfer check. Legacy oracle lineages and coarse timestamps only."""
from collections import Counter, defaultdict
from pathlib import Path
from email.utils import parsedate_to_datetime
import json
import sys
import outside140 as public
import context143 as baseline
import scored146 as s
from scored146 import p, read, save, digest, check, HERE, widen, LIMITS


def catalog(folder):
    c = Counter()
    for package in public.PACKAGES:
        source = public.azure(folder,package)
        with public.checked(folder,package) as z:
            seen = set()
            for path in z.namelist():
                if public.DELIMITER not in path:
                    continue
                key = path.split(public.DELIMITER,1)[1]
                if key not in source:
                    continue
                check(key not in seen)
                seen.add(key)
                rows = json.loads(z.read(path).decode('utf-8-sig'))['Entries']
                check(len(rows)==len(source[key]))
                times = [parsedate_to_datetime(e['ResponseHeaders']['Date']) for e in rows]
                check(all(t.tzinfo is not None and not t.microsecond for t in times))
                c['records'] += 1
                c['dates'] += len(times)
                c['at_least_two'] += int(len(times)>=2)
                for x,y in zip(times,times[1:]):
                    c['pairs'] += 1
                    c['equal'] += int(x==y)
                    c['increased'] += int(x<y)
                    c['decreased'] += int(x>y)
            check(seen==set(source))
    check(c['dates']==3458 and c['records']==654)
    return c


def transfer(folder,external):
    model = p.models()
    results = defaultdict(Counter)
    old = read('context143')['archives']
    check(s.exp.fit(folder)==tuple(LIMITS))
    totals = Counter()
    for split in ('test','r06'):
        for i,r in enumerate(p.m.p.p.partition(folder,split)):
            rows,labels,miss = p.assigned(r)
            totals[split+'_runs'] += 1
            totals[split+'_unassigned'] += miss
            answers = [p.predict_pair(*model,x)[1] for x in p.streams(rows,'clean',i)]
            masks = [baseline.widen(h,srv,m,a) for (h,(srv,obj,m)),a in
                     zip(baseline.prefixes(rows,{}),answers,strict=True)]
            for scale in ('baseline','recorded','half','double'):
                times = s.durations(rows,'recorded' if scale=='baseline' else scale)
                for a,t,q in zip(masks,times,labels,strict=True):
                    value = a if scale=='baseline' else widen(a,t,LIMITS)
                    for tag in ('all',f'q{q}'):
                        c = results[f'{split}/{scale}/{tag}']
                        c['n'] += 1
                        c['right'] += int(value==1<<q)
                        c['excluded'] += int(not value & (1<<q))
                        c['ambiguous'] += int(value.bit_count()>1)
                        c['lost'] += int(value!=a and a==1<<q)
                        c['saved'] += int(bool(value&(1<<q)) and not a&(1<<q))
        for tag in ('all',*(f'q{k}' for k in range(6))):
            a = old[f'{split}/{tag}']
            b = results[f'{split}/baseline/{tag}']
            check((a['n'],a['right'],a['excluded'])==(b['n'],b['right'],b['excluded']))
    for c in results.values():
        c['logical'] = 5*c['right']>=4*c['n'] and 20*c['excluded']<=c['n']
    return dict(pins={x.name:digest(x) for x in (Path(__file__),HERE/'scored146.py',
                HERE/'context143.json',HERE/'sources140.json',HERE/'context143.py',
                HERE/'outside140.py',p.LAB/'phase_request_duration.py')},
                limits=LIMITS,totals=totals,counts=results,dates=catalog(external))


if __name__=='__main__':
    save('transfer146',transfer(*map(Path,sys.argv[1:3])),sys.argv[3:])
