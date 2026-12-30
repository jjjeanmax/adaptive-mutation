"""Independent check of schedule cues and prior-outcome availability."""
from collections import Counter,defaultdict
from pathlib import Path
import json
import sys
import zlib
sys.path.insert(0,str(Path(__file__).resolve().parent))
import trial341m as m
from trial341m import HERE,check,H,DEST,d,ARMS


def signals(items):
    run=peak=trail=0
    for op,status in items[-48:]:
        run=run+1 if op=='O' else 0
        peak=max(run,peak)
        trail=trail+1 if op=='C' and status==200 else 0
    return (peak>=3,trail>=17)


def audit():
    f=DEST.read_bytes()
    check(H(f)==json.loads((HERE/'seal341m.json').read_bytes())['sha256'])
    rows=json.loads(zlib.decompress(f))['rows']
    gaps=defaultdict(Counter)
    plan,script=d.modules()
    for seed in m.SEEDS:
        opened,closed=plan.build(H(seed.encode()))
        for r,v in zip(opened['rows'],closed['rows'],strict=True):
            if r['part']!=4 or r['reserve'] or r['position'] not in (1,5):
                continue
            e=script.timeline(r,v)['executors']
            for participant in e:
                last=participant['requests']
                delta=round(last[-1]['at_ms']-last[-2]['at_ms'],3)
                gaps[r['cell']['case']][str((delta,last[-1]['stage']))]+=1
    roles=defaultdict(Counter)
    oldrows=iter(x for x in rows if x[0]=='old')
    for path in d.old.ZIPS:
        for record in json.loads(zlib.decompress((d.SOURCE.parents[1]/'lab02'/path).read_bytes())):
            if record['split'] not in ('test','held_out_test'):
                continue
            _,name,obs=next(oldrows)
            check(name==Path(path).stem)
            for role,packet in zip(('legit','agent'),obs,strict=True):
                values=bytes.fromhex(packet)
                labels=[x[6] for x in record['rows'] if x[5]==role]
                for col,arm in enumerate(ARMS):
                    for tag,mask in zip(labels,values[col::5],strict=True):
                        if not tag:
                            roles[role+'/'+arm].update(n=1,exact=int(mask==1),excluded=int(not mask&1))
    check(next(oldrows,None) is None)
    q0=defaultdict(Counter)
    features=defaultdict(Counter)
    changed=Counter()
    for (a,k,obs),(source,cell,group) in zip(rows,m.batches(),strict=True):
        check((a,k)==(source,cell))
        if a=='pair':
            (x,_),(y,_)=sorted(group,key=lambda p:p[0][-1][2])
            check(x[-1][0]==y[-1][0]=='C' and (x[-1][2],y[-1][2])==(0,3))
            s,t=([(op,status) for op,status,_ in seq[:-1]] for seq in (x,y))
            z=features[k]
            z['pairs']+=1
            z['identical']+=s==t
            for key,first,second in zip(('opens','reads'),signals(s),signals(t)):
                z[key+'_correct']+=not first and second
                z[key+'_different']+=first!=second
            if s==t:
                check(obs[0]==obs[1])
            continue
        if a=='old' or not k.startswith('nine/'):
            continue
        for (case,_),packet in zip(group,obs):
            masks=bytes.fromhex(packet)
            if set(q for _,_,q in case)=={0}:
                for j,arm in enumerate(ARMS):
                    values=masks[j::5]
                    check(len(values)==len(case))
                    exact=values.count(1)
                    exc=sum(v%2==0 for v in values)
                    z=q0[a+'/'+arm]
                    z.update(n=len(case),exact=exact,excluded=exc,
                             passed=int(exact*5>=4*len(case) and 20*exc<=len(case)))
                for base,new in zip(masks[0::5],masks[2::5],strict=True):
                    changed[a+'/resolved']+=not base%2 and new==1
                    changed[a+'/new_exclusions']+=base%2 and not new%2
                    changed[a+'/lost_exact']+=base==1 and new!=1
    ref=json.loads((HERE/'scores341m.json').read_bytes())
    for line,z in q0.items():
        sub,arm=line.split('/')
        name=sub+'/nine/'+arm
        check(all(ref['totals'][name+'/0'][s]==z[s] for s in ('n','exact','excluded')))
        check(ref['tests'][name]['routine']==z['passed'])
    return dict(pairs=features,q0=q0,changes=changed,final_gaps=gaps,old_roles=roles)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(d.old.cap.t.verify_or_write(HERE/'cross341m.json',audit(),bool(sys.argv[1:])))
