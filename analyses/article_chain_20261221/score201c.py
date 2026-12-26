"""Cross-check live execution, canceled reservations, destination and deadlines."""
import sys
from collections import Counter, defaultdict
from statistics import median_low
import score201b as before
import live201c as live
from live201c import HERE, check, digest, save, Execution, m, Work, trial, LIMIT
from phase_request_receiver import compatible

SEAL = '9ab48e27d71752f0d290a0c622d7d28a3dec9a40e7ef93b38ed5162bb2a4b945'


def masks(scope,models,seq,hidden,times):
    instance = before.replay_owner(scope,models)
    return [before.reissue(instance,Work(*w),at,hidden)
            for (w,*_),at in zip(seq,times,strict=True)]


def canceled(scope,models,seq,hidden):
    engine = Execution(scope,before.replay_owner(scope,models))
    slots = {'left':[0],'right':[0]}
    out = []
    for key,expected,raw,*_ in seq:
        w = Work(*key)
        mark,at = raw[0][:2]
        other = w._replace(request='canceled'+w.request)
        check(engine.reserve(other,mark-2,expected,slots) and engine.cancel(other,mark-1))
        check(engine.reserve(w,mark,expected,slots))
        q = engine.start(w,at,slots[expected],hidden=bool(hidden))
        evidence = m.p.Answer(q,w.resource in q.members,at+1) if q else None
        out.append(engine.issue(w,at+2,reply=evidence).raw)
        check(engine.finish(w,at+3,status=200))
    return out


def clocks(raw,ctrl):
    stamp,n,retired,bits,(relation,answer) = raw
    t0,start,issued,accounted,sql,use,end = stamp
    base,n0 = ctrl
    check(n0==n and len(base)==7 and stamp==sorted(stamp) and base==sorted(base))
    check(retired>=end and start<issued<start+LIMIT and accounted<start+LIMIT)
    check(relation in ('match','conflict') and answer==compatible(bits[1],relation))
    actual = accounted<use
    paired = actual and accounted-t0<min(LIMIT,base[5]-base[0])
    after = actual and accounted-start<min(LIMIT,base[5]-base[1])
    return dict(n=1,pre_sql=int(accounted<sql),actual=int(actual),strict=int(paired),
                after_start=int(after),preparation_expired=int(accounted-t0>=LIMIT),
                raw_correct=int(bits[1]==1),raw_wrong=int(not bits[1]&1),
                correct=int(answer==1),unknown=int(answer.bit_count()>1),
                wrong=int(not answer&1),timely_correct=int(answer==1 and paired),
                delivery_conflict=int(relation=='conflict'))


def report():
    check(digest(HERE/'live201c.json')==SEAL and digest(HERE/'live201b.json')==before.SEAL)
    models = m.engine()
    audit = Counter()
    cells = defaultdict(Counter)
    pairs = Counter()
    times = defaultdict(lambda:defaultdict(list))
    for prior in (True,False):
        doc = m.c.read('live201b' if prior else 'live201c')
        check(doc['pins']==(trial.pins() if prior else live.pins()) and len(doc['groups'])==64)
        for i,(route,hidden,n,rep,order) in enumerate(trial.design()):
            finals = []
            for member in range(2):
                run_id = 2*i+member
                arms = doc['groups'][run_id]
                check([r for r,_ in arms]==[rep%2,1-rep%2])
                ctrl,seq = dict(arms)[0],dict(arms)[1]
                scope = 's'+str(run_id),'batch'+str(run_id),1
                check(len(ctrl)==len(seq)==4)
                start = [x[2][0][1] for x in seq]
                issued = [x[2][0][0] for x in seq]
                factual = masks(scope,models,seq,hidden,start)
                check(canceled(scope,models,seq,hidden)==factual)
                tag = 'old' if prior else 'new'
                audit[tag+'_cancel_checked']+=4
                if prior:
                    planned = masks(scope,models,seq,hidden,issued)
                    for j,(_,_,raw,*_) in enumerate(seq):
                        check(list(planned[j])==raw[7:9])
                        # Change only calls already made, never move a current
                        # observation before the last historical observation.
                        partial = masks(scope,models,seq[:j+1],hidden,issued[:j]+start[j:j+1])[-1]
                        audit.update(changed=int(planned[j]!=factual[j]),
                                     instant=int(planned[j]!=partial),
                                     propagated=int(partial!=factual[j]))
                    continue
                prev = [0,0]
                for j,((key,expected,raw,l,r),(key0,allowed,control,l0,r0)) in enumerate(
                        zip(seq,ctrl,strict=True)):
                    check((key,expected,l,r)==(key0,allowed,l0,r0))
                    w = Work(*key)
                    check(w==Work(*scope,str(4*run_id+j),m.ROUTES[route][j],j))
                    check(expected==('left','right')[(i+j)%2] and raw[1]==n)
                    check(control[0][-1]<=raw[0][0] if rep%2==0 else raw[2]<=control[0][0])
                    total = n*(1+100*w.resource+10000*w.service)+n*(n-1)//2
                    sink = before.deposited(prev,(l,r),total)
                    prev = [l,r]
                    check((sink!=expected)==(j==3 and order==member))
                    check(raw[4][0]==('match' if sink==expected else 'conflict'))
                    check(raw[3]==list(factual[j]))
                    audit.update(live_same=1)
                    v = clocks(raw,control)
                    for label in ('all',f'position/{j}',f'size/{n}',f'pause/{int(j==2)}',
                                  f'conflict/{int(expected!=sink)}'):
                        cells[label].update(v)
                        for k,val in (('control',control[0][5]-control[0][1]),
                                      ('use',raw[0][5]-raw[0][1]),
                                      ('compute',raw[0][3]-raw[0][1])):
                            times[label][k].append(val)
                    if j==3:
                        finals.append((v,raw[3],raw[4][0]))
            if not prior:
                x,y = finals
                pairs.update(n=1,same_prediction=int(x[1]==y[1]),
                             different_actual=int(x[2]!=y[2]),
                             **{k:int(bool(x[0][k] and y[0][k])) for k in
                                ('actual','strict','after_start','pre_sql')})
    check(audit['changed']==48 and audit['live_same']==256)
    timing = {k:{name:median_low(v) for name,v in vals.items()} for k,vals in times.items()}
    return dict(seal=SEAL,counts=cells,pairs=pairs,audit=audit,median_low_ns=timing,
                delivery_pass=all(5*cells['size/'+str(n)]['strict']>=4*128 for n in (1,4096)),
                external_incidents=None)


if __name__ == '__main__':
    save('score201c',report(),sys.argv[1:])
