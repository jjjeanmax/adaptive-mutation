"""Paired changes on whole families and paired transitions. No confidence claims."""
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score122 as q
from score122 import z, require, GRID, visible, order

METHODS=('ten','fresh','refresh','mix','veto')


def differences(count):
    result=Counter()
    for hit,err in count:
        result.update(n=1,correct=hit,wrong=err,more_correct=int(hit>0),fewer_wrong=int(err<0),
                      fewer_correct=int(hit<0),more_wrong=int(err>0),
                      both_better=int(hit>0 and err<0),both_worse=int(hit<0 and err>0),
                      neither_worse=int(hit>=0 and err<=0),both_tied=int(hit==err==0))
    return dict(result)


def classify(seq,truth):
    views=visible([(t,a,k) for t,a,_,_,k in seq],GRID)
    total=Counter()
    for point,label in zip(views,truth,strict=True):
        if point and point[2]!=6:
            total['correct' if point[2]==label else 'wrong']+=1
    return total


def cohort(root,mode,banks):
    data,_=q.restore(root,mode)
    group=q.repeated(data,0)
    family=defaultdict(set)
    totals={k:defaultdict(Counter) for k in METHODS}
    transitions={k:set() for k in METHODS}
    parts=defaultdict(set)
    for record,answers,_ in group:
        fid=record['profile'],record['family']
        family[fid].add(record['mode'])
        ref=z.stats.reference(record)
        ts,qs=ref
        truth=[qs[bisect_right(ts,use)-1] for use in GRID]
        seq=order.sequence(ref)
        uid=record['run_id']
        for j,word,tags in order.contexts(seq,banks):
            for tag in ('all','train/new_prefix','train/new_edge','all_r05/new_prefix','all_r05/new_edge'):
                if tag in tags:
                    parts[tag].add((uid,j))
            if word[-2:]==(3,0):
                parts['q3_q0'].add((uid,j))
        for name in METHODS:
            totals[name][fid].update(classify(answers[name],truth))
            transitions[name].update((uid,j) for (j,_),lag in z.score.transitions(ref,answers[name]).items()
                                     if z.score.hit(lag))
    require(len(family)==108 and all(v=={'mutated','static'} for v in family.values()),'paired family')
    saved=z.read(mode+'122_result')
    delta={}
    for name in METHODS:
        expected=saved['results'][name]
        for k in ('correct','wrong'):
            require(sum(t[k] for t in totals[name].values())==expected['grid']['total'][k],'grid')
        require(len(parts['q3_q0'] & transitions[name])==expected['from_three'][0]['hit'],'transition')
        delta[name]={fid:tuple(totals[name][fid][k]-totals['ten'][fid][k] for k in ('correct','wrong'))
                     for fid in family}
    return delta,transitions,dict(parts)


def compare(root):
    banks,_=order.training(root)
    a,t,x=cohort(root,'single',banks)
    b,u,y=cohort(root,'bursts',banks)
    require(x==y and a['ten'].keys()==b['ten'].keys(),'same data')
    profiles=('all',*order.PROFILES)
    result=dict(retrospective=True,traces=q.PINS,families={},transitions={})
    for k in METHODS:
        result['families'][k]={}
        for p in profiles:
            ids=[f for f in a[k] if p=='all' or f[0]==p]
            item={m:differences(d[k][f] for f in ids) for m,d in (('single',a),('bursts',b))}
            item['both_better_both_modes']=sum(all(d[k][f][0]>0 and d[k][f][1]<0 for d in (a,b))
                                               for f in ids)
            item['neither_worse_both_modes']=sum(all(d[k][f][0]>=0 and d[k][f][1]<=0 for d in (a,b))
                                                 for f in ids)
            result['families'][k][p]=item
        result['transitions'][k]={}
        for label,ids in x.items():
            ref=t['ten']&u['ten']&ids
            current=t[k]&u[k]&ids
            result['transitions'][k][label]=dict(n=len(ids),single=len(ids&t[k]),bursts=len(ids&u[k]),
                        both=len(current),gained=len(current-ref),lost=len(ref-current))
    return result


if __name__=='__main__':
    root,*args=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        result=compare(Path(root))
    z.stats.write('family122_result',result,args)
    print(result['families']['fresh']['all'])
