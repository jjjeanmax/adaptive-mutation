"""Evaluate the choice at the observation cut separately from the receiver."""
from collections import Counter, defaultdict
from math import ceil
from capture374 import check


def adjudicate(spec,actual):
    _,_,lines,args,z,_,role,action,_,_=spec
    rows,i,chosen,sinks=actual
    # Rebuild a scalar ranking independently. The *original* immutable
    # operand determines the current purpose even if the transfer is cancelled.
    scores=[x*z+y for x,y in lines]
    expected=scores.index(max(scores))
    check(i==expected and chosen==(scores[expected],args[expected],1),"local decision")
    check(all(rows[j]==(scores[j],args[j],1) for j in range(4)),"provisional history")
    def kind(pair):
        if pair in ((72,19),(72,57)):
            return 1
        check(pair in ((72,35),(72,63)),"unknown operand")
        return 2
    m=kind(args[i])
    check(sum(len(s) for s in sinks)==int(action!="cancel"),"receiver size")
    applied=0
    for channel,bucket in enumerate(sinks,1):
        for pair,n in bucket:
            check(kind(pair)==channel and n==1 and pair in args,"wrong destination")
            check((action=="retain" and pair==args[i]) or
                  (action=="replace" and kind(pair)!=m),"wrong operand after change")
            applied=channel
    return m,applied,("q"+str(m) if role else "q0")


def metrics(events):
    values=sorted(events)
    return dict(n=len(values),min=values[0],median=values[(len(values)-1)//2],
                p95=values[ceil(.95*len(values))-1],max=values[-1])


def score(data,estimates,audit,aux):
    groups=defaultdict(lambda:defaultdict(Counter))
    counts=Counter()
    pairs=defaultdict(dict)
    timings=defaultdict(list)
    last=None
    for j,(spec,(ans,own,other),(actual,control),alts) in enumerate(
            zip(data,estimates,audit,aux,strict=True)):
        impl,b,_,_,_,_,role,action,pause,first=spec
        check(actual==control,"unpaired application work")
        m,applied,q=adjudicate(spec,actual)
        main,prior,kinds,status,issued,cost,cut=ans
        check(0<=cut<=cost<=issued<=own and other>=0,"clock")
        observed=status=="observed"
        local=issued<min(250_000_000,own)
        strict=local and issued<other
        check(not observed or m in kinds,"mechanism exclusion")
        check(not observed or set(main)<=set(alts["independent"]),"interval inclusion")
        check(not observed or set(main)<=set(alts["broad"]),"domain inclusion")
        before=(last,) if last else (1,2)
        neighbor=tuple(p for p in prior if p=="q0" or p in tuple("q"+str(z) for z in before))
        last=m
        # The previous actual mechanism is a privileged retrospective baseline.
        choices=dict(main=main,neighbor=neighbor,**alts)
        tags=("all",q,impl,str(pause),action,impl+"/"+q,str(pause)+"/"+q,
              action+"/"+q,impl+"/"+str(pause)+"/"+q,
              ("first" if first else "second")+"/"+str(pause))
        pairs[impl,b,action,pause][role]=(m,alts["no_role"],q,main,strict)
        counts.update(n=1,observed=int(observed),both_possible=int(len(kinds)==2),
                      mechanism=int(kinds==(m,)),changed=int(applied!=0 and applied!=m),
                      applied=int(applied!=0),cancelled=int(not applied),
                      receiver_same=int(kinds==(applied,) and applied!=0),
                      receiver_wrong=int(applied!=0 and applied not in kinds and observed))
        for key,t in (("cost",cost),("issue",issued),("own",own),("control",other)):
            timings[f"{pause}/{key}"].append(t)
        for tag in tags:
            g=groups[tag]
            g["mechanism"].update(n=1,single=int(kinds==(m,)),
                error=int(observed and m not in kinds),strict=int(strict and kinds==(m,)),
                delivered=int(strict),issued_before_own=int(local),
                applied=int(bool(applied)),same=int(kinds==(applied,) and applied!=0),
                wrong=int(applied!=0 and applied not in kinds and observed))
            for name,p in choices.items():
                exact=p==(q,)
                g[name].update(n=1,exact=int(exact),excluded=int(q not in p),
                               uncertain=int(q in p and not exact))
                if name=="main":
                    g[name].update(own=int(local and exact),strict=int(strict and exact))
    check(len(pairs)==1152 and counts["n"]==2304,"coverage")
    for x in pairs.values():
        u,v=x[0],x[1]
        check(u[:2]==v[:2] and u[2]!=v[2],"matched inputs")
        counts.update(pairs=1,split=int(u[3]==(u[2],) and v[3]==(v[2],)),
                      split_strict=int(u[4] and v[4] and u[3]==(u[2],) and v[3]==(v[2],)),
                      split_unknown=int(u[1]!=v[1]))
    return dict(by=groups,totals=counts,timing_ns={k:metrics(v) for k,v in timings.items()})
