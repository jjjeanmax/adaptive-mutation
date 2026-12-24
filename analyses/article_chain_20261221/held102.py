"""Audit task receiver outputs against measured replay. No new latency trial."""
from collections import Counter
from decimal import Decimal, localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score102 as r
import duration101 as d
from phase_early import Early
from phase_monitor import Receiver, ALL


def check_stream(log, times, mode, outputs):
    """Only delivery semantics. The original full-source trials did not log health names."""
    ids = ('s'*12,'t'*12)
    receiver = Receiver(mode)
    algorithm = Early(mode)
    latest = -1
    count = 0
    for i,raw in enumerate(log):
        final = i==len(log)-1
        end = times[i][2]
        ready = algorithm.update(ids,i+4,raw[3],raw[4],max(0,raw[21]),final=final)
        msg = dict(session=ids[0],task=ids[1],mode=mode,source='observed',tick=i+4,final=final,
                   responses=[list(row) for row in ready])
        view = receiver.receive(msg,end)
        for start,q,_ in ready:
            cut,at,_,off,pred = outputs[start-4]
            r.require(end==at and off==i+4-start and q==pred and cut==start*r.STEP,'response')
            count += 1
        # Independently determine the latest delivered request among outstanding offsets.
        for j in range(max(0,i-2),i+1):
            if j+outputs[j][3]==i:
                latest = max(latest,j)
        if final:
            r.require(view.reason=='observation_ended' and view.possible==ALL,'close')
        elif latest<0:
            r.require(view.reason=='no_reply' and view.possible==ALL,'first receipt')
        else:
            cut,at,call,_,_ = outputs[latest]
            expected = ALL if call==6 or end>=cut+r.DUE else (call,)
            r.require(view.possible==expected and view.request_ns==cut and view.received_ns==at,
                      'state at receipt')
    r.require(count==len(log),'unanswered')
    return count


def run(root):
    truth = d.records(root,'r06')
    data = r.read('measured102_result')
    groups = {m:{k:(Counter(),[Counter() for q in range(6)],{}) for k in ('initial','dense')}
              for m in r.LIVE}
    count = Counter()
    for condition in r.CONDITIONS:
        rows,pin = r.check_reference(condition)
        trace = r.read(condition+'102_clock')
        r.require(trace['prior']==pin and trace['condition']==condition
                  and data['details'][condition]['trace']==r.sha(r.HERE/(condition+'102_clock.json')),
                  'clock')
        seen = set()
        for idx,((uid,log),(other,raw,hashes)) in enumerate(zip(rows,trace['runs'],strict=True)):
            r.require(uid==other and len(log)==477,'run')
            times = r.clock(raw)
            if idx>=36:
                r.require(uid not in seen,'duplicate')
                seen.add(uid)
                _,ts,qs,_ = truth[uid]
                spans = d.intervals(ts,qs,d.HORIZON)
            for m in r.LIVE:
                outputs = r.series(log,times,m,hashes[m])
                count[m] += check_stream(log,times,m,outputs)
                if idx>=36:
                    emitted = [(end,cut,call) for cut,end,call,_,_ in outputs]
                    for name,args in groups[m].items():
                        d.observe(spans,emitted if name=='dense' else emitted[::4],*args)
        r.require(seen==set(truth),'r06')
        print(condition,dict(count),flush=True)
    results = {m:{k:d.result(*args) for k,args in grids.items()} for m,grids in groups.items()}
    for m,grids in results.items():
        r.require(count[m]==721224,'receipt count')
        for name,record in grids.items():
            n = 477 if name=='dense' else 120
            reference = data['totals'][m]['transitions'][name]['all']
            values = record['transitions']['all']
            r.require(sum(record['arrivals'].values())==1296*n and values['n']==15564
                      and values['hit']==reference['hit'] and values['paired']==reference['strict_pair']
                      and Decimal(record['observed_ns']['n'])+Decimal(record['unlabelled_ns'])
                      ==1296*d.HORIZON,'coverage or timing')
    return dict(replies_per_mode=count,durations=results)


if __name__=='__main__':
    folder,*args = sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec = 48
        output = run(Path(folder))
    r.stats.write('held102_result',output,args)
