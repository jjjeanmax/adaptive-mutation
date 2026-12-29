"""Audit dispatcher delay from the actual step and falsify both gap fields offline."""
import json
from pathlib import Path
import sys
from collections import Counter
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live328 as w
from live328 import cap, check, v, Task, Start

PIN = '677cba149f61d52d78fc5797ee9c29900da5e0c3b4ff463d2acbced58b6b8db6'
DEST = HERE/'audit328.json'


def recalculate():
    check(w.digest(w.DEST)==PIN)
    raw = json.loads(w.DEST.read_bytes())
    check(raw['workers']==[w.digest(p) for p in w.OUT])
    left,right = [json.loads(p.read_bytes()) for p in w.OUT]
    factory,fingerprint = w.engine()
    check(raw['binary']==fingerprint and raw['pins']==w.pins())
    counts = Counter()
    for i,(r,l,h) in enumerate(zip(raw['results'],left,right,strict=True)):
        if r['case']=='skip':
            check(not l[2] and not h[2] and not r['calls'])
            continue
        extra = int(r['case']=='gap')
        for side, (job,start,items) in enumerate((l,h)):
            signal = r['seen'][side]
            check(signal[0]==job and signal[1]==items[0][0])
            counts['started'] += 1
            counts['raw_before_actual_first_begin'] += signal[3]<items[0][1]
            counts['raw_before_actual_first_end'] += signal[3]<items[0][2]
            for idx,(key,begin,end,number) in enumerate(items,1):
                check(number==sum((idx+t)*((i+37*t)%1021) for t in range(2048)))
                if idx<=extra:
                    continue
                call = r['calls'][int(key)]
                source,token,position,marks,arrival,(mask,verified),registered,value,closed = call
                check((side,key,idx,number)==(source,token,position,value))
                check(begin<=arrival<=registered<=closed and end<=closed)
                where = ('already_finished' if end<=arrival else
                         'late_processing' if end<=registered else 'registered')
                counts['all_'+where] += 1
                if idx==1 and verified:
                    counts['trusted_first_'+where] += 1
                    counts['trusted_signal_before_end'] += marks[0][3]<end
                if int(key)>=4:
                    counts['suffix_'+where] += 1
                    counts['correct_suffix_'+where] += mask==1
        if extra:
            for forged in (False,True):
                replay(factory,r,forged,counts)
    return dict(records=PIN,counts=counts)


def replay(factory,record,forged,counts):
    tasks = tuple(Task(*t) for t in record['tasks'])
    obs = factory(tasks)
    order,kinds = record['order'],tuple(record['kinds'])
    types = v.a.ctrl.historical_subtypes('opened',kinds,order)
    cases = list(v.h.b.cases())
    sample = [cases[45*i+(7*i)%45] for i in range(10)]
    step, = [dt for plan,k,dt in sample if plan==order and k==kinds]
    seq = v.h.b.observations('opened',order,kinds,step)
    receipts,notes = (),()
    for side,token,pos,marks,received,answer,_,_,closed in record['calls']:
        _,q,*_ = next(seq)
        check(token==q.token)
        evidence = tuple(Start(Task(*s),token if forged else t,entry,at)
                         for s,t,entry,at in marks)
        a = obs.issue(tasks[side],pos-int(forged),(received,q,receipts,None,None,notes),
                      starts=evidence,subtype=types.get(token))
        if not forged:
            check(list(a)==answer)
        check(a.verified==forged)
        label = 'forged' if forged else 'original'
        counts[label+'_trusted_first'] += pos==2 and a.verified
        counts[label+'_first'] += pos==2
        if int(token)>=4:
            counts[label+'_changed'] += a.mask!=answer[0]
            counts[label+'_evaluated'] += 1
        result,bit,size,auth = next(seq)
        if auth:
            check(obs.finish(token,authorizations=(cap.ing.Grant(
                token,q.before,q.service,result.after,bit),)))
        else:
            check(obs.finish(token,ordinary=(result,bit,size)))
        receipts = (v.h.b.d.Seen(token,result.after,closed),)
        notes = (v.h.b.Note(token,q.before,result.after,closed,closed,True),)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,recalculate(),len(sys.argv)==2))
