"""Recheck causal selective responses and queueing from measured two-stream exchanges."""
from collections import Counter
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from interleave96 import w, read, HERE, require, STEP, replies
from score96 import DUE, HORIZON, MODES


def audit(mode,original=False):
    clock = read(mode+('96_stream' if original else '96_aligned'))
    pin = ('610a8fb8677d4b57257439fa05604fe0f50c772b6862817b51857f297fd8ec52'
           if original else w.sha(HERE/'live96.py'))
    log = read(mode+'96_trace')
    require(clock['mode']==mode and clock['trace']==w.sha(HERE/(mode+'96_trace.json'))
            and clock['worker']==pin,'files')
    ids = clock['indices']
    require(len(ids)==len(set(ids))==48 and min(ids)>=0 and max(ids)<252 and
            len(clock['lag_ns'])==24,'sample')
    elapsed = []
    exchanges = []
    outside = 0
    count = Counter()
    for pos,pair in enumerate(clock['lag_ns']):
        require(len(pair)==477,'ticks')
        ends = [[],[]]
        end = 0
        for i,row in enumerate(pair):
            require(len(row)==2 and all(type(v) is int and v>0 for v in row),'clock')
            end = max((i+4)*STEP,end)
            for k,lag in enumerate(row):
                end += lag
                ends[(i+k)%2].append(end)
                exchanges.append(lag)
        for side in range(2):
            rows = log['runs'][ids[2*pos+side]][1]
            for i in range(0,len(rows),4):
                later = rows[i+1] if i<476 else None
                shift,call = replies(rows[i],later)[3]
                if not shift:
                    count['immediate'] += 1
                elif later is None:
                    count['no_followup'] += 1
                else:
                    count['pending'] += 1
                    count['refreshed' if call!=6 else 'uncertain'] += 1
                end = ends[side][min(i+shift,476)]
                elapsed.append(end-(4+i)*STEP)
                outside += end>=HORIZON
    count['between_requests'] = len(exchanges)-sum(count.values())
    require(count==Counter(clock['reasons']) and clock['calls']==len(exchanges)==22896
            and clock['responses']==len(elapsed)==5760,'check totals')
    require(max(elapsed)<=DUE and outside==48,'clock mismatch')
    return dict(updates=len(exchanges),final=len(elapsed),outside_record=outside,
                longest_ns=max(elapsed),p99_ns=sorted(elapsed)[(99*len(elapsed)+99)//100-1],
                exchange_max_ns=max(exchanges),reasons=count)


if __name__=='__main__':
    old = {mode:audit(mode,True) for mode in MODES}
    require(read('transport96')==old,'original comparison')
    result = {mode:audit(mode) for mode in MODES}
    for mode,c in result.items():
        require(c['reasons']==old[mode]['reasons'],'different response reasons')
    require(sys.argv[1:] in ([],['--write']),'flags')
    if sys.argv[1:]:
        with (HERE/'aligned96.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=1,sort_keys=True)
            f.write('\n')
    else:
        require(read('aligned96')==result,'results')
    print(sum(r['updates'] for r in result.values()),sum(r['final'] for r in result.values()),
          max(r['longest_ns'] for r in result.values()))
