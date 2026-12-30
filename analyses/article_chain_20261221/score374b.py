"""374B. Release aggregate scores only after the randomized series is committed."""
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from itertools import product
import json
from pathlib import Path
from secrets import randbits
from statistics import median
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from branch374 import collect, HISTORY, JOBS, MODES, TIMEOUT, checksum, require
from verify374b import exhaustive


def summaries(times):
    return {k:dict(n=len(v),minimum=min(v),median=median(v),
                   p95=sorted(v)[(len(v)*95+99)//100-1],maximum=max(v)) for k,v in times.items()}


def truth_from_db(job,block,record):
    doc,k,val,matched=block
    observed,second,followup=record
    require(second==(k+1,val+1),"second read")
    expected=matched if job=="search" else val
    require([r[0] for r in observed]==["case","root"] and
            all(r[2]==expected for r in observed),"first results")
    later=(matched,None) if job=="search" else (None,val)
    require(followup in ([],[later]),"bad continuation")
    return bool(followup),tuple(r[3]-r[2] for r in observed)


def compare_effect(readers,products):
    if readers is None or readers!=products:
        return None,None
    spans=readers["case"]
    options=[range(a,b+1) for a,b in spans]
    projected=list(product(*options))
    ordered=[p for p in projected if tuple(sorted(p))==p]
    marginal=list(product(*(set(vals) for vals in zip(*ordered))))
    def certain(choices):
        return next(iter(choices)) if len(choices)==1 else None
    touched=certain({2 in p for p in ordered})
    independent=certain({(int(a==2)-int(b==2)+int(c==2))!=0 for a,b,c in marginal})
    return touched,independent


def count(table,key,guess,expected,strict):
    c=table.setdefault(key,Counter())
    yes=guess is not None and guess==expected
    c.update(n=1,exact=int(yes),strict=int(yes and strict),
             excluded=int(guess is not None and not yes),ambiguous=int(guess is None))


def score(rows,refs,n):
    counts,coverage,by_mode,by_job={},Counter(),{},{}
    joint=Counter()
    pairs=defaultdict(dict)
    clocks=defaultdict(Counter)
    statuses=defaultdict(Counter)
    times=defaultdict(list)
    require(len(rows)==len(refs)==n*480,"series size")
    for (prediction,control),trial in zip(rows,refs,strict=True):
        i,job,which,swap,mode,busy,after,first,block,ref,live=trial
        coverage[i,job,which,swap,mode,busy,after]+=1
        require(ref==live,"different control and observed receipts")
        outcome,deltas=truth_from_db(job,block,live)
        seen=tuple(r[1] for r in live[0])
        expected=(HISTORY[which],HISTORY[(which+i)%6])
        require(seen==(expected[::-1] if swap else expected) and outcome==after,
                "roles, trace or receiver changed")
        joint[str(int(bool(deltas[0])))+str(int(bool(deltas[1])))]+=1
        present=bool(deltas[0])
        (phases,previous,status,coeff,allowed,until,route),t,fingerprint,readers,products=prediction
        pairs[i,job,which,swap,mode,busy][after]=(fingerprint,prediction[0])
        require(not allowed and until is None,"diagnostic channel only")
        operation="q3" if job=="search" else "q5"
        actual=operation if outcome else "q0"
        elapsed,calc,next_time,end,read,cut=t
        base,control_end=control
        require(0<read<=cut<=elapsed<=next_time<end and calc>=0 and 0<base<control_end,
                "clock order")
        strict=elapsed<min(TIMEOUT,next_time,base)
        clocks[str(busy)].update(n=1,ms250=int(elapsed<TIMEOUT),strict=int(strict),
              ahead_of_read=int(elapsed<read),watch_next=int(elapsed<next_time),
              control_next=int(elapsed<base),both_ends=int(elapsed<min(end,control_end)),
              observed_first=int(first==1),matched_route=int(route=="consistent_at_cut"))
        for k,v in dict(decision=elapsed,compute=calc,read=read,cut=cut,
                        control=base,own=next_time,margin=min(base,next_time)-elapsed,
                        paired_overhead=next_time-base).items():
            times[str(busy)+"_"+k].append(v)
        statuses[mode][status]+=1
        g={"present":True,"absent":False}.get(status)
        require(g is None or (coeff and g==(0 not in coeff) and (g or coeff==(0,))),
                "inconsistent diagnostic answer")
        touched,independent=compare_effect(readers,products)
        for method,value in (("ordered",g),("any_read",touched),("independent",independent)):
            count(counts,method,value,present,strict)
            count(by_mode.setdefault(mode,{}),method,value,present,strict)
        for method,selected in (("ordered",phases),("prior",previous),
                                ("substitution",["q0",operation] if g is None else
                                 [operation] if g else ["q0"])):
            guess=selected[0] if len(selected)==1 else None
            if len(selected)>1:
                require(actual in selected,"multi-valued exclusion")
            count(counts,method+"_phase",guess,actual,strict)
            count(by_mode[mode],method+"_phase",guess,actual,strict)
        group=by_job.setdefault(f"{mode}/{job}/{busy}",{})
        count(group,"effect_"+str(int(present)),g,present,strict)
        count(group,"phase_"+actual,phases[0] if len(phases)==1 else None,actual,strict)
    expected=set(product(range(n),JOBS,range(6),range(2),MODES,range(2),range(2)))
    require(set(coverage)==expected and set(coverage.values())=={1},"cells")
    require(len(pairs)==n*240 and all(p[0][0]==p[1][0] for p in pairs.values()),"prefixes")
    same=sum(p[0][1]==p[1][1] for p in pairs.values())
    if n%6==0:
        require(len(joint)==4 and set(joint.values())=={n*120},"unbalanced consumers")
    return dict(equal_prefixes=len(pairs),equal_answers=same,joint=joint,overall=counts,mode=by_mode,
                by_job=by_job,diagnostic=statuses,clocks=clocks,times_ns=summaries(times),
                exhaustive=exhaustive())


def run():
    smoke=sys.argv[1:]==["--smoke"]
    require(smoke or sys.argv[1:]==[],"flags")
    n,seed=(1,374) if smoke else (24,randbits(96))
    path=HERE/"results374b.json"
    if not smoke:
        require(not path.exists() and not (HERE/"seal374b.json").exists(),"preserve series")
    msk=timezone(timedelta(hours=3))
    start=datetime.now(msk)
    rows,refs=collect(n,seed)
    end=datetime.now(msk)
    if not smoke:
        from channel368 import commit
        seal=commit(rows,dict(seed=str(seed),reference=checksum(refs),start=start.isoformat(),
                              end=end.isoformat()),"seal374b.json")
        require(checksum(refs)==seal["reference"],"reference changed")
    result=score(rows,refs,n)
    if not smoke:
        with path.open("x",encoding="utf8",newline="\n") as f:
            json.dump(dict(seal=seal,**result),f,indent=2,sort_keys=True)
            f.write("\n")
    print(result["equal_prefixes"],result["diagnostic"],result["clocks"])


if __name__=="__main__":
    run()
