"""Event-driven update opportunities on public, reconstructed METR timestamps."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from external418 import METR_URL, METR_SHA256, read_pinned, study_timeline, millis
from channel368 import commit, digest


def require(ok):
    if not ok:
        raise ValueError("432 timing invariant")


def eligibility(t, a, b, error, lag, budget=250):
    """Integer ms. Always means the SAME trigger works for the entire box."""
    if not (a < b and min(error, lag) >= 0 and budget > 0):
        raise ValueError("empty interval or invalid uncertainty")
    earliest, latest = t-error, t+error+lag
    sure = earliest >= a+error and latest < min(b-error, a-error+budget)
    possible = max(earliest, a-error) < min(latest+1, b+error, a+error+budget)
    return sure, possible


def check_formula():
    n = 0
    for t,b,e,d,h in product(range(-5, 10), range(1, 5), range(3), range(3), range(1, 5)):
        relevant = [x <= u+v < min(y, x+h)
                    for x in range(-e, e+1) for y in range(b-e, b+e+1) if x < y
                    for u in range(t-e, t+e+1) for v in range(d+1)]
        require((all(relevant), any(relevant)) == eligibility(t, 0, b, e, d, h))
        n += 1
    for t,ok in [(-1,False), (0,True), (249,True), (250,False)]:
        require(eligibility(t, 0, 1000, 0, 0) == (ok,ok))
    require(eligibility(10, 0, 10, 0, 0) == (False,False))
    return n


def schedules(start, read, write):
    def events(*ts):
        return sorted({t for t in ts if t is not None})
    return dict(start=events(start), read=events(read), write=events(write),
                board=events(read,write), union=events(start,read,write))


def records(chart):
    return [schedules(*(millis(row[k]) for k in ('start','read','write')))
            for row in chart['agents']]


def compare(plans, chart, seal):
    sizes = Counter()
    coverage, boxes = defaultdict(Counter), defaultdict(Counter)
    for calls,r in zip(plans, chart['agents'], strict=True):
        if r['hfStart'] is None:
            sizes['unmarked'] += 1
            continue
        a,b = millis(r['hfStart']), millis(r['hfEnd'])
        require(a < b)
        kind = 'stopped' if r['observedStop'] else 'censored'
        sizes[kind] += 1
        sizes['marked'] += 1
        for source,times in calls.items():
            ctr = coverage[source]
            ctr['present'] += int(bool(times))
            ctr['prior_250'] += int(any(a-250 <= t < a for t in times))
            ctr['only_before'] += int(bool(times) and max(times)<a)
            ctr['inside'] += int(any(a <= t < b for t in times))
            ctr['after_end'] += int(any(b <= t for t in times))
            for h in (250,1000,60000,300000):
                ctr[str(h)] += int(any(a <= t < min(b, a+h) for t in times))
            for e,d in product((0,12000,60000,300000),(0,249)):
                outcomes = [eligibility(t,a,b,e,d) for t in times]
                sure = any(s for s,_ in outcomes)
                possible = any(p for _,p in outcomes)
                dest = boxes[f'{source}/{e}/{d}']
                dest['sure'] += int(sure)
                dest['possible'] += int(possible)
                dest[kind+'_possible'] += int(possible)
                dest[kind+'_sure'] += int(sure)
                require(not sure or possible)
    require(sizes == dict(unmarked=522,marked=684,stopped=47,censored=637))
    target = (4*sizes['marked']+4)//5
    for key,v in boxes.items():
        name,e,d = key.split('/')
        require(v['sure'] <= v['possible'] <= sizes['marked'])
        require(v['possible'] == v['stopped_possible'] + v['censored_possible'])
        require(v['possible'] <= boxes[f'union/{e}/{d}']['possible'])
        v['additional_required'] = max(target-v['possible'], 0)
        if e == d == '0':
            require(v['sure'] == v['possible'] == coverage[name]['250'])
    return dict(seal=seal, sizes=sizes, target=target, coverage=dict(coverage), boxes=dict(boxes))


def main(mode):
    print('Timing comparisons:', check_formula(), flush=True)
    require(schedules(2,2,None)['union']==[2] and schedules(1,3,2)['board']==[2,3])
    if mode=='--smoke':
        return
    require(mode in ('--collect','--verify'))
    chart,_,_ = study_timeline(read_pinned(METR_URL, METR_SHA256))
    plans = records(chart)
    path = HERE/'results432.json'
    if mode=='--collect':
        require(not path.exists())
        seal = commit(plans, dict(timeline_sha256=METR_SHA256,
                                  python=sys.version.split()[0]), 'seal432.json')
    else:
        seal = json.loads((HERE/'seal432.json').read_bytes())
    require(len(plans)==seal['blocks']==1206 and seal['observations']==digest(plans)
            and seal['timeline_sha256']==METR_SHA256)
    result = compare(plans, chart, seal)
    if mode=='--collect':
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result, f, indent=2, sort_keys=True)
            f.write('\n')
    require(result == json.loads(path.read_bytes()))
    print('union:', result['coverage']['union'])
    print('upper:', {k:v['possible'] for k,v in result['boxes'].items() if k.startswith('union/')})


if __name__ == '__main__':
    main(*sys.argv[1:])
