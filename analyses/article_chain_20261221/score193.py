"""Audit strict application time, phase transitions and matched observations."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys
import verify193 as independent

ROOT = Path(__file__).resolve().parent
LAB = ROOT.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
SEAL = '5ef9f17839e2be25062077c0120e0ff1ec73902df3eeb6205f44bbcaaf19a787'
VARIANTS = ('origin', 'use', 'both', 'cautious', 'loss', 'foreign', 'corrupted')
ROLES = (0, 3, 5)
LIMIT = 250_000_000


def check(ok):
    if not ok:
        raise ValueError('inconsistent record')


def digest(path):
    return sha256(path.read_bytes().replace(b'\r\n', b'\n')).hexdigest()


def validate(folder):
    manifest = folder / 'manifest.json'
    check(digest(manifest) == SEAL)
    info = json.loads(manifest.read_bytes())
    main = ('PLAN193.md','capture193.py','verify193.py')
    for name,pin in info['files'].items():
        parent = ROOT if name in main else LAB if name=='phase_buffer_lineage.py' else folder
        check(digest(parent/name)==pin)
    check(independent.verify(folder)==10368)


def timing(result, answer):
    begin,start,sent,finish,end,closed,_ = result
    seen,issued,received,application,applied,live,_ = answer
    check((begin < application < end)==live)
    limit = start+LIMIT
    ok = live and start < applied < min(limit,finish)
    return dict(observed=seen < min(finish,limit), issued=issued < min(finish,limit),
                received=received < min(finish,limit),
                live=live, after_finish_before_close=live and applied>=finish,
                before_close_without_tie=applied<closed,
                clock_tie=applied==finish, in_budget=applied<limit,
                timely=ok),dict(to_observer=seen-sent, compute=issued-seen,
                return_path=received-issued, register=applied-received,
                total=applied-start, offer=sent-start, work=finish-start,
                close_lag=closed-finish, slack=finish-applied)


def decision(role, mask, timely):
    expected = 1 << role
    return Counter(n=1, correct=int(mask==expected), excluded=int(not mask & expected),
                   uncertain=int(mask!=expected and bool(mask & expected)),
                   timely_correct=int(timely and mask==expected),
                   timely_excluded=int(timely and not mask & expected),
                   timely_wrong_routine=int(timely and role!=0 and mask==1),
                   late_correct=int(not timely and mask==expected))


def stat(values):
    data = sorted(values)
    n = len(data)
    return dict(n=n, min=data[0], median=median(data),
                p95=data[(95*n-1)//100], max=data[-1])


def audit(folder):
    validate(folder)
    read = lambda k,n: independent.records(folder,k,n)
    jobs = read('input',10)
    outputs = read('answers',8)
    results = read('results',8)
    observed = read('observations',4)
    check(list(outputs)==list(observed))
    index = {tuple(job[:3]): key for key,job in jobs.items()}
    counters = defaultdict(lambda:defaultdict(Counter))
    timings = defaultdict(Counter)
    times = defaultdict(lambda:defaultdict(list))
    pairs = defaultdict(dict)
    paired = defaultdict(lambda:defaultdict(Counter))
    adjacent = defaultdict(Counter)
    disclosures = defaultdict(lambda:defaultdict(Counter))
    overlap = defaultdict(Counter)
    for rid,row in jobs.items():
        sid,lane,pos,n,fault,p,q,x,y = row
        old = jobs[index[sid,lane,0]][6] if pos else None
        tag = str(n)+('/error' if fault else '/clean')
        pos_key = 'second' if pos else 'first'
        if pos:
            neighbor = jobs[index[sid,1-lane,0]][6]
            adjacent[tag].update([f'{neighbor}>{q}'])
        if lane==0:
            s1,e1 = results[rid][1:4:2]
            s2,e2 = results[index[sid,1,pos]][1:4:2]
            overlap[tag].update(n=1, intersect=int(max(s1,s2)<min(e1,e2)))
        signals,durations = timing(results[rid],outputs[rid])
        ontime = signals['timely']
        timings[tag].update(signals)
        timings[tag]['n'] += 1
        timings[tag+'/q'+str(q)].update(signals)
        timings[tag+'/q'+str(q)]['n'] += 1
        for name,value in durations.items():
            times[tag][name].append(value)
        groups = [tag+'/all',tag+'/q'+str(q),tag+'/'+pos_key]
        if pos:
            groups.extend([tag+f'/q{old}>q{q}',tag+('/transition' if old!=q else '/unchanged')])
        masks = outputs[rid][-1]
        for name, mask in zip(VARIANTS,masks,strict=True):
            result = decision(q,mask,ontime)
            for group in groups:
                counters[group][name].update(result)
        others = tuple(jobs[index[sid,k,j]][6] for k in range(2) for j in range(2)
                       if (k,j)!=(lane,pos))
        cell = (tag,lane,pos,p,x,y,others)
        check(q not in pairs[cell])
        pairs[cell][q] = (masks,ontime)
        first,last,_ = observed[rid]
        for what,vector in [('origin',first),('use',last),('joint',first+last)]:
            disclosures[tag+'/'+what][(p,*vector)][q]+=1
    check(len(pairs)==3456)
    for (tag,*_),rows in pairs.items():
        check(set(rows)==set(ROLES))
        base,t0 = rows[0]
        for q in (3,5):
            other,t1 = rows[q]
            for name,b,v in zip(VARIANTS,base,other,strict=True):
                good = b==1 and v==(1<<q)
                paired[tag+f'/q0:q{q}'][name].update(
                    n=1, correct=int(good), timely_correct=int(good and t0 and t1),
                    available=int(t0 and t1))
    limits = {}
    for group,cells in disclosures.items():
        limits[group] = dict(cells=len(cells), n=sum(sum(z.values()) for z in cells.values()),
                             best_single=sum(max(z.values()) for z in cells.values()),
                             impure_cells=sum(len(z)>1 for z in cells.values()),
                             min_nonzero=min(min(z.values()) for z in cells.values()))
    for counts in adjacent.values():
        check(len(counts)==9 and set(counts.values())=={144})
    for k,data in counters.items():
        for name,c in data.items():
            n = c['n']
            check(c['correct']+c['excluded']+c['uncertain']==n)
            c['pass_timely'] = int(5*c['timely_correct']>=4*n)
            c['pass_errors'] = int(20*c['excluded']<=n)
    return dict(manifest=SEAL, order=timings, phases=counters,
                overlap=overlap, neighbor=adjacent, observable_limits=limits,
                pairs=paired, durations_ns={k:{m:stat(series) for m,series in data.items()}
                                           for k,data in times.items()})


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    report = audit(ROOT/'buffer193')
    data = json.dumps(report,indent=2,sort_keys=True)+'\n'
    path = ROOT/'score193.json'
    if sys.argv[1:]:
        with path.open('x',encoding='utf8',newline='\n') as stream:
            stream.write(data)
    else:
        check(path.read_text(encoding='utf8')==data)
    for tag in sorted(report['overlap']):
        print(tag,dict(report['order'][tag]))
        for role in ['q0','q3','q5','transition']:
            item = report['phases'][tag+'/'+role]
            print(role,*[(item[k]['n'],item[k]['timely_correct'],item[k]['excluded'])
                         for k in ('both','cautious','corrupted')])
