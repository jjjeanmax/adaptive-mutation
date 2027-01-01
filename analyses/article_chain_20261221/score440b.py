"""Paired clocks from job, task and issue. No time from a control is copied to treatment."""
from collections import Counter, defaultdict
from capture440b import fit,require
from phase_obligation440 import delivered

MODES = ('full','loss')
ARMS = ('base','continue','include','missing')
OUTCOMES = (sum(range(256))*16%997,256,1,496,7999,0xfcfdfeff)


def inspect(task,item,control,rep,table):
    history,op,previous,q = task
    traces,start,begin,end,record,flags = item
    legacy,origin,initial,stop,old,prior = control
    require(flags==prior==(previous,True))
    require(record==old==((1 if previous else None),2,q,OUTCOMES[q]))
    require(start<=begin<end and origin<=initial<stop)
    require([x[:3] for x in traces]==[x[:3] for x in legacy])
    require(''.join(x[0] for x in traces)==history+op)
    h = [(),()]
    for i,call in enumerate(traces):
        verb,code,before,sent,seen,accepted,read,a,b,pred = call
        values = []
        for m in range(2):
            mask = table.get((h[m],verb),63)
            use = i==len(history) and previous
            values += [mask,1 if use else mask,mask|1 if use else mask]
            status = None if m and (i+rep)%32<4 else code
            h[m] = h[m][-2:] + ((verb,status),)
        require(pred==tuple(values))
    ref = legacy[-1]
    require(begin<=sent and initial<=ref[3] and sent<read<=end)
    limit = min(begin+250000000,end,read,ref[6]-origin+start,ref[6]-ref[3]+sent)
    extra = min(limit,ref[6]-initial+begin)
    clocks = dict(early=int(a<limit),confirmed=int(max(accepted,a)<limit),
                  strict=int(b<limit),extra=int(b<extra),reserve=int(b+50000<extra),
                  local=int(b<min(begin+250000000,end,read)),
                  within=int(b<begin+250000000),before_read=int(b<read),
                  possible=int(sent<limit),at_service=int(accepted<limit),
                  before_accept=int(a<accepted))
    gap = delivered(pred,len(traces)%4!=0)
    results = {}
    for m in range(2):
        series = pred[3*m:3*m+3]+(gap[3*m],)
        result = []
        for x in series:
            hit = int(x==1<<q)
            loss = int(not x&(1<<q))
            result.append(dict(n=1,exact=hit,excluded=loss,
                               strict=hit*clocks['strict'],local=hit*clocks['local'],
                               early=hit*clocks['early'],confirmed=hit*clocks['confirmed'],
                               extra=hit*clocks['extra'],reserve=hit*clocks['reserve'],
                               new_exclusion=int(loss and bool(series[0]&(1<<q)))))
        results[MODES[m]] = dict(zip(ARMS,result,strict=True))
    return q,results,clocks


def score(cases,rows):
    table = fit().table
    groups = defaultdict(lambda: {m:{k:Counter() for k in ARMS} for m in MODES})
    limits = defaultdict(Counter)
    clock = defaultdict(Counter)
    for (kind,rep,order,tasks),(control,test) in zip(cases,rows,strict=True):
        require(test[0][0][-1][:3]==test[1][0][-1][:3])
        slow = 'slow' if rep%3==2 else 'fast'
        pair = []
        for task,original,active in zip(tasks,control,test,strict=True):
            q,answers,d = inspect(task,active,original,rep,table)
            pair.append(answers)
            for tag in ('all',kind,'q'+str(q),slow,'first' if order else 'second'):
                clock[tag].update(n=1,**d)
                for mode in MODES:
                    for arm in ARMS:
                        groups[tag][mode][arm].update(answers[mode][arm])
        same = [x[:3] for x in test[0][0]]==[x[:3] for x in test[1][0]]
        same_prior = test[0][-1]==test[1][-1]
        q = max(j[-1] for j in tasks)
        require(same==(kind!='different') and same_prior==(kind in ('both','neither')))
        for label in ('all',kind,'q'+str(q),slow):
            limits[label].update(n=1,same=int(same),same_context=int(same and same_prior))
            for mode in MODES:
                for arm in ARMS:
                    a,b = (r[mode][arm] for r in pair)
                    merged = {k:(max if k in ('excluded','new_exclusion') else min)(a[k],b[k])
                              for k in a}
                    if same and (arm in ('base','missing') or same_prior):
                        require(merged['exact']==0)
                    groups['pair_'+label][mode][arm].update(merged)
    return dict(groups=groups,limits=limits,clock=clock)
