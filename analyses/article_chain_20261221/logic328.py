"""Exercise the actual phase intake against the 326C schedule columns."""
from collections import Counter
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live328 as w
from live328 import Task, Start, v, cap, check

DEST = HERE/'logic328.json'
NAMES = (*w.NAMES[:-1],'coherent_error','loss_after_start','lost_auth')


def replay(factory,case,condition,mode,reverse):
    order,kinds,step = case
    aliases = 'xy' if reverse else 'yx'
    tasks = tuple(Task('task'+s,1,'worker'+s,k,1) for s,k in zip('AB',aliases))
    prior = condition in ('gap','coherent_error')
    traces = [[str(i) for i,v0 in enumerate('ABBB'+order) if v0==x] for x in 'AB']
    if prior:
        for i,trace in enumerate(traces):
            trace.insert(0,'prior'+str(i))
    starts = [Start(task,traces[i][0],2,3) for i,task in enumerate(tasks)]
    if condition=='coherent_error':
        # Drop the same real prefix from the worker statement and the counter.
        starts = [a._replace(token=traces[i][1]) for i,a in enumerate(starts)]
    if condition=='late':
        starts = [s._replace(received=step*(i+1)+1) for i,s in enumerate(starts)]
    types = v.a.ctrl.historical_subtypes(mode,kinds,order)
    seq = v.h.b.observations(mode,order,kinds,step,reverse=reverse)
    obs = factory(tasks)
    out = []
    pos = [0,0]
    for j,event in enumerate(seq):
        side = int(('ABBB'+order)[j]=='B')
        pos[side] += 1
        q = event[1]
        actual = pos[side]+int(prior)
        check(traces[side][actual-1]==q.token)
        marks = w.deliver(condition,side,starts,pos[side])
        offset = int(prior)-int(condition=='coherent_error')
        offset += int(condition=='loss_after_start' and j>=4 and not side)
        if obs.broken:
            out.append((63,False))
            next(seq)
            continue
        a = obs.issue(tasks[side],pos[side]+offset,event,starts=marks,subtype=types.get(q.token))
        out.append(tuple(a))
        result, bit, size, auth = next(seq)
        if auth:
            lost = condition=='lost_auth' and side==1
            ok = obs.finish(q.token,authorizations=() if lost else
                (cap.ing.Grant(q.token,q.before,q.service,result.after,bit),))
            check(ok!=lost)
        else:
            check(obs.finish(q.token,ordinary=(result,bit,size)))
    check(len(out)==9)
    return out


def tally(c,mask,valid,shared,forced,side):
    c.update(n=1,verified=int(valid),correct=int(mask==1),excluded=int(not mask&1),
             uncertain=int(mask!=1 and bool(mask&1)),disabled=int(mask==63),
             shared_correct=int(shared==1),shared_excluded=int(not shared&1),
             disagrees_shared=int(mask!=shared),unearned_shared=int(forced and not valid))
    c[side+'_correct'] += int(mask==1)
    c[side+'_excluded'] += int(not mask&1)


def calculate():
    origin = w.pins()
    factory,binary = w.engine()
    frozen = json.loads(v.DEST.read_bytes())['controls']
    stats = {}
    for mode in ('opened','missing'):
        for name in NAMES:
            c = Counter()
            for case,reference in zip(v.h.b.cases(),frozen[mode],strict=True):
                out = replay(factory,case,name,mode,False)
                check(out==replay(factory,case,name,mode,True))
                forced = name in ('both','first','second','coherent_error')
                interrupted = False
                for side,(mask,verified),r in zip(case[0],out[4:],reference,strict=True):
                    supported = name in ('both','coherent_error') or (
                        name=='first' and side=='A') or (name=='second' and side=='B')
                    interrupted |= name=='lost_auth' or (name=='loss_after_start' and side=='A')
                    if name=='loss_after_start':
                        supported = not interrupted
                    check(verified==supported)
                    check(mask==(63 if interrupted else r[1 if supported else 2]))
                    tally(c,mask,verified,r[1 if forced else 2],forced,side)
            check(c['n']==2250)
            stats[mode+'/'+name] = dict(c,passes=5*c['correct']>=4*c['n'] and 20*c['excluded']<=c['n'])
        print(mode,flush=True)
    check(w.pins()==origin)
    return dict(pins=origin,binary=binary,source=w.PIN,results=stats)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,calculate(),len(sys.argv)==2))
