"""Paired changes to observed events only. Stress timing has no measured delivery."""
from collections import Counter
import sys
import numpy as np
from measure88 import (HERE,LAB,Path,GRID,stream,json,MODELS,PIN,frozen,old,BASE,
                       control_frames,frames,check)
from phase_replay.order_check import match,cohort
from phase_replay.rank_check import SOURCES,degrade,targets,write,PROFILES,metrics,threadpool_limits
from phase_replay.background_check import frozen as background, PIN as BG
from phase_replay.background_fit import frames as bg_frames


def selected(name):
    if name=='control':
        return *old(BASE)['control'],control_frames
    if name=='background':
        return *background(BG)['background'],bg_frames
    return *frozen(PIN)[name],frames


def test(rows,model,config,project,condition):
    factor = {'twice':2, 'triple':3}.get(condition,1)
    ends = [i*.2 for i in range(1,len(GRID)*factor+1)]
    parts,why = [],Counter()
    for r in rows:
        check(all(r['source_status'][k]=='available' for k in SOURCES),'incomplete')
        if factor==1:
            events,status = degrade(r,condition)
            ref = r
        else:
            events = [(t*factor,j) for t,j in stream(r)]
            status = None
            ref = dict(truth=[dict(time_s=v['time_s']*factor,state=v['state']) for v in r['truth']])
        guesses = [model.score(x,quality) for x,quality in project(events,config,ends,status)]
        y,shifts = zip(*targets(ref,ends))
        check(len(y)==len(guesses),'missing answer')
        why.update(g.reason for g in guesses)
        calls = np.array([g.possible[0] if len(g.possible)==1 else 6 for g in guesses])
        # Placeholder probabilities for missing/rebuilding sources are never scored.
        prob = np.array([g.probabilities or (1/6,)*6 for g in guesses])
        parts.append(dict(y=y,changes=shifts,normal=r['scenario']==0,pred={'x':(calls,prob)}))
    res = metrics(parts,'x')
    if why['missing_source'] or why['recovering']:
        for metric in ('brier','ece','log_loss'):
            del res[metric]
    res['reasons'] = dict(why)
    res['false_routine'] = sum(z[0] for z in res['confusion'][1:])
    res['false_active'] = sum(res['confusion'][0][1:6])
    pure = np.concatenate([r['pred']['x'][0] for r in parts if r['normal']])
    res['pure'] = dict(n=len(pure),false_active=int(((pure!=0)&(pure!=6)).sum()))
    return res


def audit(root,name):
    head = selected(name)
    dev,archives = cohort(root)
    check(len(dev)==36,'test')
    data = {'r05':{c:test(dev,*head,c) for c in ('intact','twice','triple')}}
    for p in PROFILES:
        rows = [r for r in archives if r['profile']==p]
        check(len(rows)==72,'wrong group')
        data[p] = {c:test(rows,*head,c) for c in ('intact','silent_loss','reported_gap','late')}
        r = data[p]['intact']
        print(name,p,r['correct'],r['excluded'],r['ambiguous'],r['false_routine'],flush=True)
    return data


if __name__=='__main__':
    check(sys.argv[2] in (*MODELS,'background'),'name')
    with threadpool_limits(limits=1):
        output = audit(Path(sys.argv[1]),sys.argv[2])
    dest = HERE/(sys.argv[2]+'88_stress.json')
    if sys.argv[3:]==['--write']:
        write(dest,output)
    else:
        match(output,json.loads(dest.read_bytes()))
