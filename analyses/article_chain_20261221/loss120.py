"""Exact conditional return-count distribution under two specified delivery laws."""
from collections import Counter
from decimal import localcontext
from fractions import Fraction
from pathlib import Path
import sys
import snap120 as z
from verify120 import m, require, stats, read

# State = number of lost lanes. Each independent lane is stationary with loss 1/10.
# 0 -> 1 with probability 1/45, 1 -> 0 with probability 1/5 in burst mode.
INITIAL=(81,18,1)
BURST=((1936,88,1),(396,1593,36),(81,648,1296))


def distribution(windows,chain):
    """Integer coefficients over a common denominator. A window is a list of
    (tick index, hit with both snapshots, hit with at least one missing)."""
    if not windows:
        return [1]
    require(all(sum(row)==2025 for row in BURST),'transition mass')
    mass={(0,False,k):v for k,v in enumerate(INITIAL)}
    last=None
    for marks in windows:
        for index,full,missing in marks:
            if last is not None:
                require(index>last,'overlapping windows')
                for _ in range(index-last if chain else 1):
                    nxt=Counter()
                    for (n,hit,k),weight in mass.items():
                        for j,factor in enumerate(BURST[k] if chain else INITIAL):
                            nxt[n,hit,j]+=factor*weight
                    mass=nxt
            last=index
            nxt=Counter()
            for (n,hit,k),weight in mass.items():
                nxt[n,hit or (missing if k else full),k]+=weight
            mass=nxt
        tally=Counter()
        for (n,hit,k),weight in mass.items():
            tally[n+int(hit),False,k]+=weight
        mass=tally
    result=[0]*(len(windows)+1)
    for (n,_,_),weight in mass.items():
        result[n]+=weight
    return result


def multiply(x,y):
    result=[0]*(len(x)+len(y)-1)
    for i,a in enumerate(x):
        for j,b in enumerate(y):
            result[i+j]+=a*b
    return result


def bounds(n,d):
    lower,rem=divmod(n*10**9,d)
    return [lower,lower+int(bool(rem))]


def summary(poly,threshold):
    den=sum(poly)
    num=sum(i*p for i,p in enumerate(poly))
    return dict(n=len(poly)-1,mean=str(Fraction(num,den)),mean_billionths=bounds(num,den),
                probability_billionths=bounds(sum(poly[threshold:]),den),
                support=[next(i for i,v in enumerate(poly) if v),
                         max(i for i,v in enumerate(poly) if v)])


def windows(ref,answers):
    ts,qs=ref
    names=('renew','full10','ten','chain')
    base=answers['renew']
    require(all(a[1]<b[1] for a,b in zip(base,base[1:])), 'non-increasing arrivals')
    require(all(len(answers[k])==len(base) and
                all(a[:2]==b[:2] and b[3]==0 for a,b in zip(base,answers[k]))
                for k in names), 'unequal clocks')
    result=[]
    actual=Counter()
    for j in range(1,len(qs)):
        if qs[j-1]!=3 or qs[j]!=0 or ts[j]>=z.score.risk.HORIZON:
            continue
        end=min(ts[j+1],z.score.risk.HORIZON) if j+1<len(ts) else z.score.risk.HORIZON
        events=[]
        for i,(cut,at,_,off,q) in enumerate(base):
            if ts[j]<cut<=at<end and at<=ts[j]+z.score.risk.DUE and at<cut+z.score.risk.DUE:
                events.append((i,answers['full10'][i][4]==0,q==0))
        result.append(events)
        for k in names:
            actual[k]+=int(any(answers[k][i][4]==0 for i,_,_ in events))
    return result,actual


def analyze(folder,mode):
    group,meta=z.checked(folder,mode)
    saved=read(mode+'120_snaptrace')
    prev=read(mode+'120_snap')
    require(len(group)==len(saved['runs'])==216 and
            prev['trace']==m.sha(m.HERE/(mode+'120_snaptrace.json')) and
            meta==read(mode+'120_result')['meta'],'binding')
    polys={k:[1] for k in ('independent','burst')}
    count=Counter()
    found=Counter()
    eligible=Counter()
    for idx,((r,answers,raw),loss) in enumerate(zip(group,z.masks())):
        ref=stats.reference(r)
        if not any(a==3 and b==0 and t<z.score.risk.HORIZON
                   for a,b,t in zip(ref[1],ref[1][1:],ref[0][1:])):
            continue
        (_,calls,_),_,_,_=z.process(r,answers,raw,loss,saved['runs'][idx])
        win,hits=windows(ref,calls)
        found.update(hits)
        count[str(len(win))]+=1
        for items in win:
            pattern=''.join('B' if full and missing else 'F' if full else 'M' if missing else '-'
                            for _,full,missing in items)
            eligible[pattern or 'none']+=1
        for k in polys:
            polys[k]=multiply(polys[k],distribution(win,k=='burst'))
    require(found==Counter({k:prev['results'][k]['from_three'][0]['hit']
                            for k in ('renew','full10','ten','chain')})
            and sum(eligible.values())==102,'recorded returns')
    return dict(trace=prev['trace'],observed=found,windows=count,patterns=eligible,
                laws={k:summary(poly,82) for k,poly in polys.items()})


if __name__=='__main__':
    folder,mode,*args=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        output=analyze(Path(folder),mode)
    stats.write(mode+'120_loss',output,args)
    print(mode,output['laws'])
