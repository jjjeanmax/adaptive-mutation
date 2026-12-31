"""Evaluate the sealed updates at the next actual launch, not at publication."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from forecast412b import ARMS, timeline, seal
from forecast412 import (HERE, Counter, json, pairwise, DAY, rows, ms, record, check,
                         RUNNING, UNCERTAIN, IDLE)
from collections import defaultdict


def classification(a,b,t):
    return 'pending' if t<a else 'done' if t>=b else 'live'


def published(data):
    times=Counter()
    for a,b in pairwise(data):
        if not (a['reply']==b['reply'] and all(
                r['tool']=='Bash' and not r['background'] and r['does']!='never ran'
                and all(r[k+'_s'] for k in ('answered','started','process_started','process_ended'))
                for r in (a,b))):
            continue
        if ms(b,'written')>=ms(a,'answered'):
            continue
        aa,ab,ba,bb=[ms(v,k) for v in (a,b) for k in ('process_started','process_ended')]
        if ms(b,'started')>=ms(a,'answered'):
            times['wait']+=1
            times['wait_overlap']+=int(max(aa,ba)<min(ab,bb))
            continue
        times['n']+=1
        times['cross']+=int(a['chat']!=b['chat'])
        times['early']+=int(ab<=ba)
        times['reverse']+=int(bb<=aa)
        times['A_late']+=int(aa>ba)
        times['A_live']+=int(aa<=ba<ab)
        times['equal']+=int(ab==ba or bb==aa)
        margin=min(ab,bb)-max(aa,ba)
        times['both']+=int(margin>0)
        times['both_strict']+=int(margin>2)
    return times


def at_use(stream,end,w,mode):
    cutoff=end if mode!='strict' else min(w+250,end)
    for received,decision in reversed(stream):
        if received<cutoff:
            if mode=='fresh' and end-received>=250:
                return UNCERTAIN
            return decision
    return UNCERTAIN


def count(table,stream,mode,ba,w,label):
    answer=at_use(stream,ba,w,mode)
    row=table[label]
    row['n']+=1
    row['yes']+=int(answer==RUNNING)
    row['no']+=int(answer==IDLE)
    row['unknown']+=int(answer==UNCERTAIN)


def evaluate(data):
    check(seal(data)==json.loads((HERE/'seal412b.json').read_bytes()))
    new=lambda:defaultdict(Counter)
    g=defaultdict(new)
    transitions=Counter()
    notices=Counter()
    skipped=Counter()
    shifts=defaultdict(lambda:[new() for _ in range(32)])
    for i,a,b,packets in timeline(data):
        aa,ab,ba,bb=[ms(v,k) for v in (a,b) for k in ('process_started','process_ended')]
        if None in (aa,ab,ba,bb):
            skipped['unmeasured']+=1
            continue
        w=ms(b,'written')
        label=classification(aa,ab,ba)
        transitions[classification(aa,ab,w+5)+'/'+label]+=1
        not_never='never ran' not in (a['does'],b['does'])
        notices['contradictory']+=int(not not_never)
        notices['app_after_250']+=int(b['started_s'] and ms(b,'started')+5>=w+250
                                      or not b['started_s'])
        notices['late_'+label]+=int(not b['started_s'] or ms(b,'started')+5>=w+250)
        for mode in ('strict','use','fresh'):
            for arm,stream in packets[0].items():
                count(g[mode+'/'+arm],stream,mode,ba,w,label)
                if not_never:
                    count(g[mode+'/consistent/'+arm],stream,mode,ba,w,label)
                if min(abs(ba-aa),abs(ba-ab))>2:
                    count(g[mode+'/stable/'+arm],stream,mode,ba,w,label)
            for miss,source in (('start',1),('finish',2)):
                for arm in ('events','dispatch','forced'):
                    bucket=shifts[mode+'/'+miss+'/'+arm]
                    for s in range(32):
                        pick=source if (i+s)%32<4 else 0
                        count(bucket[s],packets[pick][arm],mode,ba,w,label)
    # Keep one vector per offset. Ordering is n, yes, no, unknown for each truth.
    order=['live','pending','done']
    compact={name:[[x[l][v] for l in order for v in ('n','yes','no','unknown')]
                   for x in batch] for name,batch in shifts.items()}
    return dict(raw=published(data),nominal=g,truth_order=order,shifts=compact,
                skipped=skipped,notices=notices,changes=transitions)


if __name__=='__main__':
    result=evaluate(rows(0))
    record('results412b.json',result)
    for k in ('raw','notices','changes','skipped'):
        print(k,result[k])
    for name,panel in result['nominal'].items():
        if name.count('/')==1:
            print(name,[[l,*[panel[l][key] for key in ('n','yes','no','unknown')]]
                        for l in result['truth_order']])
