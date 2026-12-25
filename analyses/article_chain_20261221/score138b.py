"""On-process preview costs versus observed service time, not live deadlines."""
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path
import sys
import preview138b as b
from preview138b import check, read, save, digest, HERE, LAB, ALL, LIMIT, m
from score138 import reference, matching, clock_summary

PIN = '5166a4cfbf9d4691711f57f55ad4d3ec6bb795d5857cbdcaeb2b8c4a4a238420'


def score(root):
    check(digest(HERE/(b.COST+'.json'))==PIN)
    tape = read(b.COST)
    for k,v in tape['files'].items():
        check(digest((LAB if k=='phase_request_preview.py' else HERE)/k)==v)
    frozen = read(m.TRACE)
    model = m.weights()
    counts = defaultdict(Counter)
    paired = defaultdict(Counter)
    elapsed = defaultdict(list)
    for i,(r,prev) in enumerate(zip(m.source(root),tape['runs'],strict=True)):
        _,answers = b.run(m.incoming(r),i,model,frozen['runs'][i]['clean/lineage'],prev)
        truth = reference(r)
        events = (e for e in r['events'] if e['source']=='http'
                  and e['target']!='peer' and e['received_s']<24)
        both = []
        for record,event,(costs,values) in zip(truth,events,answers,strict=True):
            q = record[3]
            limit = min(Decimal(str(event['latency_ms']))*1_000_000,LIMIT)
            fits = []
            for j,(name,answer) in enumerate(zip(b.NAMES,values,strict=True)):
                if answer is None:
                    continue
                ok = answer == 1 << q
                for key in (name, name+'/'+str(q)):
                    c = counts[key]
                    c['n'] += 1
                    c['right'] += int(ok)
                    c['excluded'] += int(not answer & (1<<q))
                    c['unknown'] += int(answer==ALL)
                    if j<2:
                        c['fits_right'] += int(ok and costs[j]<limit)
                        c['fits_right_extra1'] += int(ok and costs[j]+1_000_000<limit)
                if j<2:
                    elapsed[name].append(costs[j])
                    fits.append(ok and costs[j]<limit)
            elapsed['checked_minus_direct'].append(costs[1]-costs[0])
            both.append(fits)
        for q,a,z in matching(truth,False):
            for j,name in enumerate(b.NAMES[:2]):
                for key in (name,name+'/'+str(q)):
                    paired[key]['n'] += 1
                    paired[key]['both_fit_right'] += int(both[a][j] and both[z][j])
    check(counts['checked']['n']==counts['direct']['n']==6088)
    check(counts['wrong']['n']==counts['common']['n']==4497)
    check(all(counts[k]['n']==counts[k]['unknown'] for k in ('wrong','missing','other','expired')))
    return dict(capture=PIN,source=digest(Path(__file__)),counts=counts,matched=paired,
                elapsed_ns={k:clock_summary(seq) for k,seq in elapsed.items()})


if __name__ == '__main__':
    result = score(Path(sys.argv[1]))
    for k in b.NAMES:
        print(k,dict(result['counts'][k]))
    print(result['elapsed_ns'],result['matched']['checked'])
    save('result138b',result,sys.argv[2:])
