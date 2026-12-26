"""Audit provenance and clocks from sealed SQLite reads without using labels as input."""
from collections import Counter, defaultdict
from statistics import median
import sys

from prepare135 import HERE, check, digest, read, save
import live203 as run
from phase_request_history import ALL, LIMIT

SEAL = '96719314cea463661fa6f77707a81bcc5f97682bfeccee71a35bef76e26475d2'
FAULTS = ('replay','lost','version','expired','alias','copy')


def result(service,n,page):
    return [n,n*(10000*service+100*page)+n*(n-1)//2]


def verify(data,service,n,page,mode):
    t = data['times']
    check(len(t)==9 and all(type(i) is int and i>0 for i in t) and sorted(t)==t)
    expected = result(service,n,page)
    check(data['row']==expected and data['total']==sum(expected) and data['values']==[page,page])
    if mode!='observed':
        check(data['receipt'] is None)
    if mode=='numeric':
        check(data['sql']==data['audit']==[])
        return None
    check(len(data['sql'])==len(data['audit'])==1)
    sql,executed = data['sql'][0]
    source,bound = data['audit'][0]
    check(source in run.SOURCES and t[5]<=bound<=executed<=t[6])
    check(sql==f'SELECT count(*),sum(val) FROM sheet WHERE page={page} AND pos<{n}')
    return source


def timings(obs,control,correct):
    _,order,_,start,issued,call,_,used,_ = obs
    paired = control[7]-control[1]
    wall = issued-order < LIMIT
    prior = issued < call
    usable = issued < used
    wins = issued-order < paired
    from_start = issued-start < min(LIMIT,control[7]-control[3])
    return dict(pre_call=int(prior),ties=int(issued==call),pre_use=int(usable),
                budget=int(wall),beats_control=int(wins),before_without_pair=int(correct and prior and wall and usable),
                strict=int(correct and prior and usable and wall and wins),
                start_strict=int(correct and prior and usable and from_start),
                sequence_only=int(correct and usable and wall and wins),
                slack_at_start=int(start-order < min(LIMIT,paired)))


def costs(times):
    prep,order,ready,start,issued,call,fetched,used,end = times
    return dict(prep=order-prep,sources=ready-order,selection=start-ready,observation=issued-start,
                order_issue=issued-order,order_use=used-order,query=fetched-call,
                prep_use=used-prep,prep_end=end-prep)


def probe(data,truth,service,n,page):
    plain = result(service,n,page)
    altered = result(service,n,1+page%3)
    check(plain!=altered)
    check(data['rows']==[plain,plain] and set(data['errors'])==set(FAULTS))
    check(len(data['effects'])==len(data['log'])==2)
    check(all(x in run.SOURCES for x in data['log']))
    check(all(v in (plain,altered) for v in data['effects']))
    check(data['chosen'][2]==ALL)
    inferred = [s for s,e in zip(run.SOURCES,data['effects']) if e==altered]
    swapped,fixed = data['log']
    return dict(sensitivity_agrees=int(inferred==[truth]),
                changed_after_record=int(swapped!=data['chosen'][0]),
                pinned_matches=int(fixed==data['chosen'][0]==truth),
                **{f'blocked_{name}':int(v==[False,'unknown','unknown',ALL])
                   for name,v in data['errors'].items()})


def score(data):
    check(data['pins']==run.pins() and data['seed']==260203 and len(data['trials'])==128)
    totals = defaultdict(Counter)
    samples = defaultdict(list)
    pairs = Counter()
    by_value = defaultdict(Counter)
    last = 0
    for i,(group,design) in enumerate(zip(data['trials'],run.design(),strict=True)):
        service,n,target,page,order = design
        check([group[k] for k in ('service','n','prescribed','page')]==[service,n,target,page])
        flags = []
        for j,(case,(side,modes)) in enumerate(zip(group['cases'],order,strict=True)):
            check(case['work']==[f's{i}',f't{j}',1,f'r{2*i+j}',service,0])
            arms = dict(case['arms'])
            check([k for k,_ in case['arms']]==modes and set(arms)==set(run.MODES))
            sources = {}
            for mode in modes:
                arm = arms[mode]
                sources[mode] = verify(arm,service,n,page,mode)
                times = arm['times']
                check(last<=times[0])
                last = times[-1]
                for name,cost in costs(times).items():
                    samples[f'{n}/{mode}/{name}'].append(cost)
            truth = sources['observed']
            check(truth==sources['audit']==side)
            observed = arms['observed']
            source,agreement,phases = observed['receipt']
            check(phases==ALL and source in (*run.SOURCES,'unknown'))
            by_value[service,n,page,target][truth]+=1
            right = source==truth
            expected = 'match' if truth==target else 'deviation'
            stats = dict(count=1,correct=int(right),agrees_with_owner=int(target==truth),
                         correct_comparison=int(expected==agreement),all_phases=int(phases==ALL))
            obs,ctrl = observed['times'],arms['numeric']['times']
            samples[f'{n}/slack'].append(ctrl[7]-ctrl[1]-(obs[3]-obs[1]))
            stats.update(timings(obs,ctrl,right))
            stats.update(probe(case['probe'],truth,service,n,page))
            for key in ('all',str(n),truth,expected):
                totals[key].update(stats)
            flags.append(stats)
        for k in ('count','correct','strict','sequence_only','correct_comparison','sensitivity_agrees'):
            pairs[k]+=int(all(x[k] for x in flags))
    check(all(v['order']==v['prior'] for v in by_value.values()))
    return dict(raw=SEAL,totals=totals,pairs=pairs,value_only_groups=len(by_value),
                value_ceiling=sum(max(v.values()) for v in by_value.values()),
                median_ns={k:median(v) for k,v in samples.items()},
                external_incidents=None,phase_accuracy=None,independent_delivery=None)


if __name__=='__main__':
    check(digest(HERE/'live203.json')==SEAL)
    save('score203',score(read('live203')),sys.argv[1:])
