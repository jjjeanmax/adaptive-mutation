"""Join the two fixed output streams; re-evaluate sums and classify actual copies."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live347 as t
from live347 import H,check,s,c

OUT=HERE/'results347.json'
DUE=250_000_000


def load():
    pins=json.loads((HERE/'seal347.json').read_bytes())['files']
    data=[]
    for f in (t.DATA,t.OUT):
        raw=f.read_bytes()
        check(H(raw)==pins[f.name])
        obj=json.loads(zlib.decompress(raw))
        check(obj['pins']==t.pins())
        data.append(obj['rows'])
    return data


def distribution(a):
    a=sorted(a)
    n=len(a)
    return dict(n=n,min=a[0],median=a[n//2],p95=a[(95*n-1)//100],
                p99=a[(99*n-1)//100],maximum=a[-1])


def scores():
    stream, ledger=load()
    rec={(i,m):(perm,rows) for i,m,perm,rows in stream}
    kept={(i,m):rows for i,m,rows in ledger}
    check(len(rec)==len(stream)==len(kept)==len(ledger)==len(t.MODES)*2*t.N)
    stats,gates,pairs=({} for _ in range(3))
    seen=defaultdict(Counter)
    clock=defaultdict(list)
    evidence=defaultdict(Counter)
    train=list(c.g.c.c.training())
    base=c.m.Marginal(train[:144],train[144:])
    for i,(family,plan) in enumerate(t.design()):
        control={(r[0],r[1]):r[10]-r[2] for r in rec[i,'control'][1]}
        check(len(control)==sum(map(len,plan)))
        expected=None
        for mode in t.MODES:
            perm, rows = rec[i,mode]
            check(sorted(perm)==[0,1] and len(rows)==len(control))
            values=[]
            for k in (0,1):
                shift=7*k if i%2 and family=='stages' else 0
                table=[(193*(i+1)+7*j+shift)%1021 for j in range(128)]
                values.append((table,sum(idx*x for idx,x in enumerate(table,1))))
            outputs={}
            for k,j,when,cells in kept[i,mode]:
                check(k not in outputs and j==len(plan[k])-1)
                table,total=values[k]
                label={(total,):0,
                        tuple(table[::2]):3,tuple(table[1::2]):5}
                outputs[k]=(label[tuple(cells)],when)
            targets=[outputs[k][0] for k in (0,1)]
            if expected is None:
                expected=targets
            check(expected==targets)
            if family=='paired':
                check(plan[0]==plan[1] and values[0]==values[1])
                check(sorted(targets)==[0,3 if i<t.N+t.N//2 else 5])
            else:
                check(targets==[0,0])
            arms=['M','supported','reserve']
            phase=[[Counter() for q in range(6)] for name in arms]
            firsts=[[Counter() for q in range(6)] for name in arms]
            ends=[{}, {}, {}]
            live=[base.stream(),base.stream()]
            index=[0,0]
            prev=[0,0]
            last_status=[None,None]
            for row in rows:
                k,j,begin,received,ready,masks,early,reg,late,bound,first,done,total,reason,ack=row
                check(j==index[k] and prev[k]<=begin<=received<=reg<=first<=done<=ack)
                index[k]+=1
                check(total==values[k][1])
                op,status,q=plan[k][j]
                if j==len(plan[k])-1:
                    check(done<=outputs[k][1]<=ack)
                prev[k]=done
                key=family+'/'+mode
                z=seen[key]
                z['n']+=1
                if reason:
                    z['stopped/'+reason]+=1
                clock[key+'/first'].append(first-begin)
                clock[key+'/done'].append(done-begin)
                if mode=='control':
                    check(not masks and early is None and bound is None and not (ready or late))
                    continue
                check(len(masks)==3 and all(type(x) is int and 1<=x<=63 for x in masks))
                src=t.situation(mode,j)
                check((early is not None)==(src=='bound'))
                check((bound is not None)==(src in ('bound','after')))
                if early is not None:
                    check(early==perm[k]==bound and received<=ready<=reg and not late)
                elif bound is not None:
                    check(bound==perm[k] and reg<=late<=first and not ready)
                else:
                    check(not ready and not late)
                evidence[src].update(n=1,early=early is not None,confirmed=bound is not None)
                if mode=='bound':
                    direct=live[k].issue(c.g.method(op),op)
                    check(masks==[direct]*3)
                    live[k].finish(status)
                    z['matched']+=1
                ok=reg-begin<=DUE and reg<first
                before=ok and reg-begin<control[k,j]
                z.update(in_time=ok, before_control=before, early=early is not None,
                         confirmed=bound is not None, late=bool(late),tied=reg==first)
                clock[key+'/registration'].append(reg-begin)
                clock[key+'/overhead'].append(first-begin-control[k,j])
                first_phase=last_status[k]!=q
                last_status[k]=q
                for a,(name,answer) in enumerate(zip(arms,masks,strict=True)):
                    if family=='paired':
                        if j+1==len(plan[k]):
                            ends[a][k]=answer,ok,before
                        continue
                    good=answer==1<<q
                    items=[phase[a][q]]
                    if first_phase:
                        items.append(firsts[a][q])
                    for item in items:
                        item.update(n=1,exact=good,excluded=not answer & (1<<q),
                                    timely=ok and good,prior=before and good,
                                    multiple=answer.bit_count()>1)
            check(index==list(map(len,plan)))
            if mode=='control':
                continue
            for a,name in enumerate(arms):
                prefix=mode+'/'+name
                if family=='paired':
                    ans=[ends[a][k] for k in (0,1)]
                    good=all(x[0]==1<<q for x,q in zip(ans,targets))
                    label=prefix+'/q'+str(max(targets))
                    pairs.setdefault(label,Counter()).update(
                        n=1,both=good,matched=ans[0][0]==ans[1][0],
                        timely=good and all(x[1] for x in ans),
                        prior=good and all(x[2] for x in ans),
                        correct=sum(x[0]==1<<q for x,q in zip(ans,targets)),
                        excluded=sum(not x[0] & (1<<q) for x,q in zip(ans,targets)))
                    continue
                for cut,table in (('all',phase[a]),('first',firsts[a])):
                    k=prefix+'/'+cut
                    check(all(x['n'] for x in table))
                    for q,item in enumerate(table):
                        stats.setdefault(k+'/q'+str(q),Counter()).update(item)
                        stats.setdefault(k,Counter()).update(item)
                    entry=gates.setdefault(k,Counter())
                    entry['n']+=1
                    for goal in ('exact','timely','prior'):
                        entry[goal]+=all(5*x[goal]>=4*x['n'] and 20*x['excluded']<=x['n'] for x in table)
    return dict(stats=stats, gates=gates, pairs=pairs, events=seen, evidence=evidence,
                elapsed_ns={k:distribution(v) for k,v in clock.items()})


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    raw=(json.dumps(scores(),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    check(OUT.read_bytes()==raw)
    print(H(raw))
