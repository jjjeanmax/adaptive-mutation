"""Evaluate the frozen four forecasts, plus the same conditional rule for each."""
from bisect import bisect_right
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture315 as joint
from capture315 import p,x,c,check,old,NAMES,PreviousAction
from score314b import add,first,enough
import score313 as a


def archive(rows,part,mode):
    path=joint.file(part,mode)
    original=old.file(part,mode)
    for pin,file in [('pins315.json',path),('pins314c.json',original)]:
        check(x.sha(file)==json.loads((p.HERE/pin).read_bytes())[file.name])
    tape,previous=path.read_bytes(),original.read_bytes()
    check(tape[:32]==joint.seal() and previous[:32]==old.seal())
    raw,source=zlib.decompress(tape[64:]),zlib.decompress(previous[64:])
    pos=prev=0
    digest=sha256()
    cells,onset,totals,pairs,phases,errors,confidence,affected,paired = (
        defaultdict(Counter) for _ in range(9))
    lag,svc=[],[]
    for r,links in rows:
        digest.update(b'new')
        active=r['slots'].get('agent')
        edges=[x.v.clock(t['time_s']) for t in r['truth']]
        stop=r['stop']*x.UNIT
        state=[[PreviousAction() for _ in range(4)] for _ in range(2)]
        current,answers=defaultdict(list),{}
        end=old_end=0
        for e,j in p.wire(r,mode):
            t,kind,k,v,w,_=e
            digest.update(c.WIRE.pack(*e))
            delay,=c.LATENCY.unpack_from(raw,pos)
            pos+=c.LATENCY.size
            old_delay,=c.LATENCY.unpack_from(source,prev)
            prev+=c.LATENCY.size
            check(min(delay,old_delay)>0)
            end=max(t,end)+delay
            old_end=max(t,old_end)+old_delay
            if kind:
                check(j is None)
                for instance in state[k]:
                    instance.returned(t,v,w,bound=True)
                continue
            svc.append(delay)
            lag.append(end-t)
            rec=old.OUT.unpack_from(source,prev)
            prev+=old.OUT.size
            packet=joint.OUT.unpack_from(raw,pos)
            pos+=joint.OUT.size
            check((packet[0],packet[4],packet[8])==(rec[0],rec[2],rec[4]))
            check(packet[4:8]==tuple(instance.enter(t,v,code,retain=bool(w),bound=True)[2]
                                    for instance,code in zip(state[k],packet[:4],strict=True)))
            s,slot,method,_,_,_,q,idx,http,key=r['calls'][j]
            check((t,k,v)==(s,slot,method))
            when=t*x.UNIT
            i=bisect_right(edges,when)-1
            check(i>=0 and q==(r['truth'][i]['state'] if k==active else 0))
            deadline=min(stop,(t+x.DUE)*x.UNIT,http*x.UNIT)
            if k==active and i+1<len(edges):
                deadline=min(deadline,edges[i+1])
            valid=(k!=active or idx==i) and end*x.UNIT<deadline
            within=valid and edges[i]<when and end*x.UNIT<edges[i]+x.DUE*x.UNIT
            for u,name in enumerate(NAMES):
                code=packet[u]
                conf=packet[8+u%4]
                check(0<=code<=6 and conf<=10000 and (packet[u%4]==6)==(conf<8564))
                kept=code if valid else 6
                add(totals[name],kept,q)
                add(totals[name+'/raw'],code,q)
                add(cells[name+'/'+r['profile']+'/'+str(q)],kept,q)
                add(phases[name+'/'+str(q)],kept,q)
                if kept not in (6,q):
                    errors[f'{name}/{q}'][str(kept)] += 1
                if kept!=6 and u<4:
                    confidence[name].update(n=1,correct=code==q,confidence_1e4=conf,
                                             sq_1e8=(conf-int(code==q)*10000)**2)
                answers[name,key]=kept==q
                if k==active and idx>0 and edges[idx]<stop:
                    old_valid=(idx==i and edges[i]<when and
                        old_end*x.UNIT<min(deadline,edges[i]+x.DUE*x.UNIT))
                    current[name,idx].append((code,within,rec[0],old_valid,packet[u-u%4]))
        for name in NAMES:
            for tag,group in links.items():
                y=pairs[name+'/'+tag]
                y['n']+=len(group)
                y['ok']+=sum(answers[name,i] and answers[name,j] for i,j in group)
            entered=False
            for h,t in enumerate(edges):
                if not h or t>=stop:
                    continue
                q=r['truth'][h]['state']
                seq=current[name,h]
                s=[v[:2] for v in seq]
                first(onset[name+'/'+str(q)],s,q)
                if q==1:
                    f='first' if not entered else 'repeat' if r['truth'][h-1]['state']==0 else 'active'
                    first(onset[name+'/'+f],s,q)
                    if seq:
                        code,timely,baseline,old_valid,reference=seq[0]
                        before,after=(reference,code) if timely else (6,6)
                        if f=='first' and baseline==6 and old_valid:
                            add(affected[name],after,q)
                        paired[name+'/'+f][f'{before}/{after}']+=1
                    entered=True
    check(pos==len(raw) and prev==len(source) and digest.digest()==tape[32:64]==previous[32:64])
    ref=json.loads((p.HERE/'score314c.json').read_bytes())[part+'_'+mode]
    for name,tag in (('ms_shift','order'),('ms_shift_context','symmetric')):
        check(totals[name+'/raw']==ref['totals'][tag+'/raw'])
    if part=='r06' and mode=='clean':
        check(all(affected[k]['n']==161 for k in NAMES))
    passed=Counter()
    for key,v in cells.items():
        passed[key.split('/')[0]]+=enough(v)
    def quantiles(arr):
        arr.sort()
        return [arr[(len(arr)*q-1)//100] for q in (50,95,100)]
    print(part,mode,[(n,passed[n],onset[n+'/1']['first']) for n in NAMES[:4]],flush=True)
    return dict(passed=passed,totals=totals,phases=phases,cells=cells,onset=onset,pairs=pairs,
                first_abstentions=affected,q1_transitions=paired,errors=errors,confidence=confidence,
                work_ns=quantiles(svc),end_ns=quantiles(lag))


if __name__=='__main__':
    docs={}
    for part in ('test','r06'):
        rows=list(a.start_rows(Path(sys.argv[1]),part))
        for mode in x.MODES:
            docs[part+'_'+mode]=archive(rows,part,mode)
    docs['pins']={k:x.sha(p.HERE/k) for k in ('pins315.json','score315.py','score314c.json',
        'score313.py','score308.py','score306.py','capture314c.py')}
    x.save(p.HERE/'score315.json',docs)
