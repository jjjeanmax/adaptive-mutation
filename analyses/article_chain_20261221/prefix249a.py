"""Passive diagnostic. Reuse 246 base masks and feasible assignment sets."""
from collections import Counter
import json
from pathlib import Path
import sys
import score246 as s
from score246 import cap, a, check, MODES
from phase_request_handler_history import CATALOG, DESCRIBE, UNMAPPED
from phase_request_two_lines import GAP, DEPTH, Track, append

TESTS=('handler_only','status_only','cross','catalog','unmapped')


def update(prior,group):
    # A simultaneous group never supplies evidence to its own forecasts.
    if len(group)!=1 or group[0][0]!='GET':
        return ()
    return (*(prior or ()),group[0][1:])[-DEPTH:]


def signal(hist,site,kind):
    if kind not in (CATALOG,UNMAPPED):
        return 0
    events={(k,status) for server,k,status in hist or () if server==site}
    both=(DESCRIBE,200) in events and (CATALOG,401) in events and (UNMAPPED,401) in events
    denied=any(status==401 for _,status in events)
    return 1+2*denied+4*both+8*(both and kind==CATALOG)+16*(both and kind==UNMAPPED)


def single(rec,i,mode,base):
    _,batches=cap.replay.inputs(rec,i,mode)
    lines=[Track(()),Track(())]
    signals=[]
    for events,owners,close in batches:
        tick=events[-1]['at']
        before=[t.history if 0<tick-t.last<=GAP else () for t in lines]
        by_owner=[[],[]]
        for call,k,end in zip(events[-1]['calls'],owners,close['results'],strict=True):
            flags=signal(before[k],call['service'],call['kind']) if call['method']=='GET' else 0
            signals.append(flags | (32 if flags&4 else 0))
            by_owner[k].append((call['method'],call['service'],call['kind'],end['status']))
        for k,g in enumerate(by_owner):
            if g:
                lines[k]=Track(update(before[k],g),tick)
    return signals


def legacy(rec,i,mode,base):
    loss=iter(a.ARCH.m.losses(len(base),mode.removeprefix('both_'),i))
    states=cap.start()
    signals=[]
    for tick,j,x,status in cap.p.timed(rec):
        if j is None:
            states=cap.reconcile(states,x,status)
            continue
        method,site,kind=x
        if next(loss):
            status,kind=None,0
        paths=list(cap.eligible(states,tick))
        check(paths)
        flags=0
        if method=='GET':
            flags=31
            possible=False
            for _,_,hist in paths:
                bit=signal(hist,site,kind)
                possible|=bool(bit&4)
                flags&=bit
            if possible:
                flags|=32
        signals.append(flags)
        group=[(method,site,kind,status)]
        states={append(state,k,Track(update(hist,group),tick,status or -1))
                for state,k,hist in paths}
        check(0<len(states)<=256)
    return signals


def audit(folder,root):
    control=s.sealed()['records']
    stats={}
    for part in ('r08b',*a.PARTS):
        source=a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        for i,rec in enumerate(source):
            forecasts={}
            for mode in MODES:
                series=cap.unpack(control.pop(f'{part}/{i}/{mode}'))
                base=[r[0] for r in series]
                flags=(single if part=='r08b' else legacy)(rec,i,mode,base)
                check(len(flags)==len(base))
                forecasts[mode]=(base,flags)
            labels,pairs,first,(known,joint,info)=s.evaluation(rec,part)
            edges={j for j,z in enumerate(s.reference(rec)) if z[5]} if part=='r08b' else set()
            for mode,(base,flags) in forecasts.items():
                check(len(base)==info['n'])
                for bit,name in (*enumerate(TESTS),(2,'any_base'),(2,'any_uncertain'),
                                 (4,'unmapped_uncertain'),(5,'possible'),(5,'possible_uncertain')):
                    out=stats.setdefault(f'{part}/{mode}/{name}',Counter())
                    selected={j for j,m in enumerate(flags) if m&(1<<bit) and
                              (name in ('any_base','possible') or (base[j]!=2 and base[j]&2
                              if name.endswith('_uncertain') else base[j]==7))}
                    out.update(n=len(base),selected=len(selected),runs=bool(selected),
                               changed=sum(base[j]!=2 for j in selected))
                    if not selected:
                        continue
                    out.update('q'+str(q) for j,q in labels if j in selected)
                    out.update(edges=len(edges&selected),first=len(first&selected),
                               pairs=sum(q==1 and l not in selected and base[l]==1 and u in selected and base[u]!=2
                                         for q,l,u in pairs))
                    result=[2 if j in selected else m for j,m in enumerate(base)]
                    out.update(s.change(known,joint,base,result))
    check(not control)
    return stats


if __name__=='__main__':
    check(len(sys.argv)==3)
    print(json.dumps(audit(Path(sys.argv[1]),Path(sys.argv[2])),sort_keys=True,indent=2))
