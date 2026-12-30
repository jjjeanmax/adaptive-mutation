"""Only after a seal. Identify compatible lanes with the whole log for evaluation."""
import sys
from pathlib import Path
from bisect import bisect_right
from collections import Counter, defaultdict
import json
import re

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from anonymous365 import forecast, ref, require, compact, raw_records, a, verify_or_write
from phase_request_anonymous import Forecast

WIDTHS = (1, 2, 4, 8, None)
NAMES = ('drop','retained','b1','b2','b4','b8','ordinal','lane')


def synchronous_control():
    r = json.loads((HERE/'live307b.json').read_bytes())
    service = {x['call']:x for x in r['server']}
    tasks = {x['call']:x for block in r['audits'] for x in block}
    requests = {x['call']:x for x in r['requests']}
    require(len(service) == len(tasks) == len(requests) == 192)
    require(service.keys() == tasks.keys() == requests.keys())
    groups = Counter()
    seen = set()
    for session in r['sessions']:
        by_lane = []
        for port, key in session['mapping']:
            calls = sorted((x for x in service.values() if x['task'] == key),
                           key=lambda x:x['registered'])
            require(len(calls)==4 and all(x['port']==port for x in calls))
            by_lane.append(calls)
            seen.update(x['call'] for x in calls)
        require(len(by_lane)==2)
        for pair in zip(*by_lane, strict=True):
            at = min(x['registered'] for x in pair)
            counts = [sum(tasks[event['call']]['end'] < at for event in line) for line in by_lane]
            groups['/'.join(map(str,counts))] += 1
    require(len(seen)==192 and sum(groups.values())==96)
    return groups


def score(outputs):
    refs = compact()
    rows = defaultdict(lambda: [0]*4)
    changed = Counter()
    collision = Counter()
    pairs = defaultdict(lambda:[0]*4)
    covered = Counter()
    def put(tag, mask, q):
        r = rows[tag]
        r[0] += 1
        r[1 if mask == 1 << q else 2 if not mask & (1 << q) else 3] += 1

    for rec in raw_records():
        key = rec['run_id']
        group = 'paired' if rec['scenario'] else 'single'
        forecast_rows = outputs[key]
        direct = ref.direct(rec)
        links = ref.compatibility(direct, rec['clients'])
        times = [t['time_s'] for t in rec['truth']]
        ordered = []
        miss = 0
        pool = defaultdict(lambda:[[],[]])
        last = {}
        ids = [i for i in sorted(direct,key=lambda i:direct[i]['received_s'])
               if direct[i]['received_s'] < rec['observation_end_s']]
        require(ids == list(forecast_rows))
        for i in ids:
            row = direct[i]
            target,verb,path = row['target'],row['method'],row['path']
            legacy,keep,counts = forecast_rows[i]
            f = Forecast(keep,counts)
            base = Forecast(legacy,counts).union()
            role, known = links[i]
            t = row['received_s']
            rank = bisect_right(times,t)-1
            require(rank >= 0)
            incident_q = rec['truth'][rank]['state']
            covered[group+'/total'] += 1
            if role == 'ambiguous':
                miss += 1
                covered[group+'/ambiguous'] += 1
                for name,mask in [('drop',base),('retained',f.union())]:
                    possibilities = {1, 1 << incident_q}
                    covered[name+'/unknown_all_correct'] += int(all(mask==bit for bit in possibilities))
                    covered[name+'/unknown_some_correct'] += int(mask in possibilities)
                    covered[name+'/unknown_all_excluded'] += int(all(not mask & bit for bit in possibilities))
                    covered[name+'/unknown_some_excluded'] += int(any(not mask & bit for bit in possibilities))
                continue
            lane = ref.ACTORS.index(role)
            q = incident_q if lane else 0
            require(keep[lane] and legacy[lane])
            require(known is not None)
            ordered.append([target,verb,re.sub(r'\d+', 'n', path),path,row['status'],role,q,t])
            answers = (base,f.union(),*(f.conditional(lane,k) for k in WIDTHS),keep[lane])
            phase = f'q{q}'
            category = 'incident' if q else 'preparation' if lane else 'routine'
            tags = ['all',phase,category]
            if lane in last and last[lane] != q:
                tags += ['transition','into_'+phase]
            last[lane] = q
            if group=='paired':
                collision['known'] += 1
                collision['two_free'] += int(all(keep))
                collision['two_free_distinct_masks'] += int(all(keep) and len(set(keep))>1)
                for k, arm in zip(WIDTHS,NAMES[2:-1],strict=True):
                    mask = -1 if k is None else (1<<k)-1
                    collision[arm] += int(all(keep) and ((counts[0]^counts[1]) & mask)==0)
                if incident_q:
                    pool[rank,target,verb,path][lane].append((q,answers))
            if answers[0]!=answers[1]:
                changed[group+'/'+category+'/affected'] += 1
                for arm, before, after in [('gain',answers[0],answers[1]),('loss',answers[1],answers[0])]:
                    changed[group+'/'+category+'/'+arm] += int(after == 1<<q)
                    changed[group+'/'+category+'/'+arm+'_containment'] += int(
                        not before & (1<<q) and bool(after & (1<<q)))
            for name,mask in zip(NAMES,answers,strict=True):
                for tag in tags:
                    put('/'.join((group,name,tag)),mask,q)
        require(ordered == refs[key]['rows'] and miss == refs[key]['miss'])
        for left,right in pool.values():
            for (zero,routine),(q,incident) in zip(left,right):
                require(zero == 0 and q>0)
                for name,u,v in zip(NAMES,routine,incident,strict=True):
                    for tag in ['all',f'q{q}']:
                        p = pairs[name+'/'+tag]
                        p[0] += 1
                        p[1] += int(u==1 and v==1<<q)
                        p[2] += int(not u & 1 or not v & (1<<q))
                        p[3] += int(u==v)
    require(all(sum(r[1:])==r[0] for r in rows.values()))
    require(rows['paired/retained/all'][0]==24919 and rows['single/retained/all'][0]==3071)
    return dict(columns=['known','exact','excluded','uncertain'],rows=rows,changes=changed,
                coverage=covered,collisions=collision,synchronous=synchronous_control(),
                pair_columns=['total','both_exact','any_exclusion','same_mask'],pairs=pairs)


if __name__ == '__main__':
    forecasts,seal = forecast()
    require(a.encode(json.loads((HERE/'seal365.json').read_bytes())) == a.encode(seal))
    metrics = score(forecasts)
    verify_or_write('results365.json', dict(seal=seal['sha256'],**metrics))
    for k in NAMES:
        print(k,metrics['rows']['paired/'+k+'/all'],metrics['pairs'][k+'/all'])
    print(metrics['coverage'],metrics['synchronous'])
