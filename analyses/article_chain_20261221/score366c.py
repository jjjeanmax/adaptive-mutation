"""Score fixed service positions only after replay matches the committed forecast."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from cadence366c import (a, require, ref, selected, cases, forecast, verify_or_write,
                         ARMS, MODES, tracks, schedule)

COLUMNS = ('n','exact','excluded','line_chosen','wrong_line','joint')
PAIR = ('pairs','phases','joint','excluded')


def labelled(rec, compact, lines):
    direct = ref.direct(rec)
    times = [t['time_s'] for t in rec['truth']]
    side = {i:j for j,line in enumerate(lines) for i,*_ in line}
    truth, ordered, last = {}, [], {}
    matched = defaultdict(lambda:[[],[]])
    for i in sorted(side,key=lambda k:direct[k]['received_s']):
        row = direct[i]
        t, lane = row['received_s'], side[i]
        target,verb,path = row['target'],row['method'],row['path']
        rank = bisect_right(times,t)-1
        require(rank>=0)
        incident_q = rec['truth'][rank]['state']
        q = incident_q if lane else 0
        ordered.append([target,verb,re.sub(r'\d+', 'n', path),path,row['status'],ref.ACTORS[lane],q,t])
        tags = ['all',f'q{q}','incident' if q else 'preparation' if lane else 'routine']
        if lane in last and last[lane]!=q:
            tags.extend(['transition',f'into_q{q}'])
        last[lane] = q
        if incident_q and len(lines)==2:
            matched[rank,target,verb,path][lane].append(i)
        truth[i] = (lane,q,tags)
    require(ordered==compact['rows'])
    pairs = [(j,k) for left,right in matched.values() for j,k in zip(left,right)]
    require(len({i for pair in pairs for i in pair})==2*len(pairs))
    return truth,pairs


def score(outputs):
    refs = selected()
    seeds = {key:i for i,key in enumerate(sorted(refs))}
    rows, paired, records = defaultdict(Counter),defaultdict(Counter),defaultdict(Counter)
    for rec in cases():
        key = rec['run_id']
        lines,missing = tracks(rec)
        group = 'paired' if len(lines)==2 else 'single'
        require(missing==refs[key]['miss'])
        truth, pairs = labelled(rec,refs[key],lines)
        for mode in MODES:
            _, shared = schedule(lines,mode,seeds[key])
            answers = outputs[key][mode]
            require(set(answers)==set(truth))
            for idx,arm in enumerate(ARMS):
                prefix = '/'.join((group,mode,arm))+'/'
                local = defaultdict(Counter)
                for i,(lane,q,tags) in truth.items():
                    mask,guess = answers[i][idx]
                    require(0<mask<64 and guess in (None,0,1))
                    exact = int(mask==1<<q)
                    excluded = int(not mask & (1<<q))
                    chosen = int(guess is not None)
                    joint = int(exact and (group=='single' or guess==lane))
                    sample = (1,exact,excluded,chosen,chosen*int(guess!=lane),joint)
                    metrics = dict(zip(COLUMNS,sample,strict=True))
                    for tag in tags:
                        rows[prefix+tag].update(metrics)
                        if i in shared:
                            rows[prefix+'overlap/'+tag].update(metrics)
                    local[q].update(metrics)
                records[prefix+'all'].update(n=1,
                    joint=int(all(5*v['joint']>=4*v['n'] and 20*v['excluded']<=v['n']
                                  for v in local.values())))
                for j,k in pairs:
                    q = truth[k][1]
                    require(q>0 and truth[j][:2]==(0,0) and truth[k][0]==1)
                    x,u = answers[j][idx]
                    y,v = answers[k][idx]
                    both = int(x==1 and y==1<<q)
                    sample = (1,both,int(both and u==0 and v==1),
                              int(not x&1 or not y&(1<<q)))
                    metrics = dict(zip(PAIR,sample,strict=True))
                    for tag in ('all',f'q{q}'):
                        paired[prefix+tag].update(metrics)
                        if j in shared and k in shared:
                            paired[prefix+'overlap/'+tag].update(metrics)
    def packed(table,fields):
        return {key:[v[f] for f in fields] for key,v in table.items()}
    for group in ('single','paired'):
        require(len({rows[f'{group}/{m}/{arm}/all']['n'] for m in MODES for arm in ARMS})==1)
    require(len({paired[f'paired/{m}/{arm}/all']['pairs'] for m in MODES for arm in ARMS})==1)
    return dict(columns=COLUMNS,pair_columns=PAIR,rows=packed(rows,COLUMNS),
                pairs=packed(paired,PAIR),records=records)


if __name__ == '__main__':
    out,seal = forecast()
    require(a.encode(json.loads((HERE/'seal366c.json').read_bytes()))==a.encode(seal))
    results = dict(seal=seal['sha256'],**score(out))
    verify_or_write('results366c.json',results)
    for mode in MODES:
        print(mode,*(results['rows'][f'paired/{mode}/{arm}/all'] for arm in ARMS))
