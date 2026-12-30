"""Evaluate the frozen streams, including joint caller/phase at paired requests."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from renewal366 import a, require, ref, selected, cases, forecast, verify_or_write, ARMS

COLUMNS = ('n','exact','excluded','line_chosen','wrong_line','joint',
           'joint_0us','joint_100us','joint_1ms','wrong_singleton')
PAIR = ('pairs','phases','joint','excluded','joint_0us','joint_100us','joint_1ms')
DELAYS = (0,100_000,1_000_000)


def margin(times,returns,t,rank,cut,changed,lane):
    # A matched serial request belongs to the first later return from that lane.
    # No deadline or return timestamp was available to the estimator.
    end = returns[lane][bisect_right(returns[lane],t)]
    limit = min(cut,t+.25,end)
    if rank+1<len(times):
        limit = min(limit,times[rank+1])
    if changed:
        limit = min(limit,times[rank]+.25)
    return round(limit*1e9) - round(t*1e9)


def score(outputs):
    refs = selected()
    rows = defaultdict(lambda:Counter())
    pairs = defaultdict(Counter)
    covered, comparisons = Counter(),defaultdict(Counter)
    unknown = defaultdict(Counter)
    per_record = defaultdict(Counter)
    for rec in cases():
        key = rec['run_id']
        group = 'paired' if rec['scenario'] else 'single'
        forecasts = outputs[key]
        direct = ref.direct(rec)
        links = ref.compatibility(direct,rec['clients'])
        times = [t['time_s'] for t in rec['truth']]
        returns = [sorted(c['time_s'] for c in rec['clients'] if c['actor']==role)
                   for role in ref.ACTORS]
        ordered, missed = [],0
        matched = defaultdict(lambda:[[],[]])
        last = {}
        local = defaultdict(Counter)
        ids = [i for i in sorted(direct,key=lambda i:direct[i]['received_s'])
               if direct[i]['received_s'] < rec['observation_end_s']]
        require(ids==list(forecasts))
        for i in ids:
            row, answers = direct[i],forecasts[i]
            target,verb,path = row['target'],row['method'],row['path']
            role,_ = links[i]
            t = row['received_s']
            rank = bisect_right(times,t)-1
            require(rank>=0)
            incident_q = rec['truth'][rank]['state']
            covered[group+'/total'] += 1
            if role=='ambiguous':
                covered[group+'/ambiguous'] += 1
                missed += 1
                possible = {1,1<<incident_q}
                for name,(mask,guess) in zip(ARMS,answers,strict=True):
                    u = unknown[group+'/'+name]
                    u['exact_min'] += int(all(mask==bit for bit in possible))
                    u['exact_max'] += int(mask in possible)
                    u['excl_min'] += int(all(not mask & bit for bit in possible))
                    u['excl_max'] += int(any(not mask & bit for bit in possible))
                    u['joint_max'] += int(guess is not None and mask==(1<<incident_q if guess else 1))
                continue
            lane = ref.ACTORS.index(role)
            q = incident_q if lane else 0
            bit = 1<<q
            ordered.append([target,verb,re.sub(r'\d+', 'n', path),path,row['status'],role,q,t])
            phase = f'q{q}'
            category = 'incident' if q else 'preparation' if lane else 'routine'
            tags = ['all',phase,category,rec['profile'],rec['mode']]
            changed = lane in last and last[lane]!=q
            if changed:
                tags += ['transition','into_'+phase]
            last[lane] = q
            slack = margin(times,returns,t,rank,rec['observation_end_s'],changed,lane)
            if incident_q and group=='paired':
                matched[rank,target,verb,path][lane].append((q,answers,slack))
            base,source = answers[0]
            for name,(mask,guess) in zip(ARMS,answers,strict=True):
                require(0<mask<64 and guess in (None,0,1))
                exact = int(mask==bit)
                excluded = int(not mask & bit)
                chosen = int(guess is not None)
                joint = int(exact and (group=='single' or guess==lane))
                sample = (1,exact,excluded,chosen,chosen*int(guess!=lane),joint,
                          *(joint*int(slack>d) for d in DELAYS),int(excluded and mask.bit_count()==1))
                for tag in tags:
                    rows['/'.join((group,name,tag))].update(dict(zip(COLUMNS,sample,strict=True)))
                local[name,q].update(n=1,exact=exact,excluded=excluded,joint=joint)
                if group=='paired':
                    comparisons[name].update(
                        gain=int(joint and not (base==bit and source==lane)),
                        lost=int(not joint and base==bit and source==lane),
                        new_excl=int(excluded and bool(base&bit)),
                        saved_excl=int(not excluded and not base&bit))
        require(ordered==refs[key]['rows'] and missed==refs[key]['miss'])
        for arm in ARMS:
            records = [v for (k,_),v in local.items() if k==arm]
            per_record[group+'/'+arm].update(n=1,
                phases=int(all(5*v['exact']>=4*v['n'] and 20*v['excluded']<=v['n'] for v in records)),
                joint=int(all(5*v['joint']>=4*v['n'] and 20*v['excluded']<=v['n'] for v in records)))
        for left,right in matched.values():
            for (zero,routine,u),(q,incident,v) in zip(left,right):
                require(zero==0 and q>0)
                for name,(x,k),(y,j) in zip(ARMS,routine,incident,strict=True):
                    both = int(x==1 and y==1<<q)
                    right_tasks = int(both and k==0 and j==1)
                    sample = (1,both,right_tasks,int(not x&1 or not y&(1<<q)),
                              *(right_tasks*int(min(u,v)>d) for d in DELAYS))
                    for tag in ('all',f'q{q}',rec['profile']):
                        pairs[name+'/'+tag].update(dict(zip(PAIR,sample,strict=True)))
    for k in ARMS:
        main = rows['paired/'+k+'/all']
        old = rows['paired/strict/all']
        cmp = comparisons[k]
        require(main['joint']-old['joint']==cmp['gain']-cmp['lost'])
        require(main['excluded']-old['excluded']==cmp['new_excl']-cmp['saved_excl'])
        require(rows['single/'+k+'/all']==rows['single/strict/all'])
    def project(values, columns):
        return {key:[v[t] for t in columns] for key,v in values.items()}
    return dict(columns=COLUMNS,rows=project(rows,COLUMNS),coverage=covered,unknown=unknown,
                pair_columns=PAIR,pairs=project(pairs,PAIR),controls=comparisons,records=per_record)


if __name__ == '__main__':
    forecasts,seal = forecast()
    require(a.encode(json.loads((HERE/'seal366.json').read_bytes()))==a.encode(seal))
    metrics = score(forecasts)
    verify_or_write('results366.json',dict(seal=seal['sha256'],**metrics))
    for k in ARMS:
        print(k,metrics['rows']['paired/'+k+'/all'],metrics['pairs'][k+'/all'])
    print(metrics['coverage'])
