"""Join the two independent numerical records after sealing the estimate stream."""
from collections import Counter,defaultdict
from pathlib import Path
from statistics import median
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live329 as t
from live329 import cap,v,digest,check
DEST = HERE/'time329.json'
LIMIT = 250000000


def describe(rows):
    x = sorted(rows)
    return dict(n=len(x),median=median(x),p95=x[(95*len(x)-1)//100],maximum=x[-1])


def coverage(s,estimates,workers,clock):
    serial,i,j,flag,mode,assigned,reports = s
    web = t.CODES[mode]
    check(len(reports)==(0 if not mode else 2 if mode==3 else 1))
    markers = {}
    seen = {}
    for ss,stamps,obs in reports:
        check(ss==serial)
        for side,stamp in stamps:
            check(side not in markers and workers[side][1]<=stamp)
            markers[side] = stamp
        prev = -1
        for row in obs:
            k,x,n,token,start,received,issued,bit,registered = row
            check(k==serial and type(bit) is int and 1<=bit<=63 and token not in seen)
            check(start<=received<=issued<=registered and prev<=received)
            check(x in dict(stamps) and markers[x]<=received)
            prev = registered
            seen[token] = row
    if mode:
        check(sorted(seen)==list(range(9)) and set(markers)=={0,1})
    bytoken = {}
    for side,(ss,start,items) in enumerate(workers):
        check(ss==serial and assigned[side]<start and len(items)==4+side)
        prev = start
        for pos,(token,begin,math,end,value) in enumerate(items,1):
            check(prev<=begin<=math<end and token not in bytoken)
            check(value==sum((pos+u)*((i+37*u)%1021) for u in range(2048)))
            prev = end
            if mode:
                check(seen[token][1:5]==[side,pos,token,begin])
                if mode==1:
                    check(seen[token][7]==63)
            bytoken[token] = (side,begin,math,end)
            clock[web+'/end'].append(end-begin)
            clock[web+'/math'].append(end-math)
            clock[web+'/before_math'].append(math-begin)
    check(sorted(bytoken)==list(range(9)))
    check(tuple(bytoken[k][0] for k in range(9))==estimates)
    overlap = {k:any(x!=y and max(b,c)<min(d,e)
                    for y,_,c,e in bytoken.values()) for k,(x,_,b,d) in bytoken.items()}
    return bytoken,seen,overlap


def audit(pin):
    check(len(pin)==64 and digest(t.DEST)==pin)
    doc = t.load(t.DEST)
    check(doc['workers']==[digest(p) for p in t.TRACES] and doc['pins']==t.pins())
    workers = [t.load(p) for p in t.TRACES]
    source = json.loads(t.a.DEST.read_bytes())
    check(doc['binary']==source['binary'])
    counters,clock,pairs = defaultdict(Counter),defaultdict(list),defaultdict(Counter)
    stream = zip(t.plan(),doc['rows'],*workers,strict=True)
    total = 0
    for (serial,i,j,flag,m,choice),row,l,r in stream:
        check([serial,i,j,flag,m]==row[:5])
        if serial%6==0:
            group = []
            key = 'opened' if flag else 'missing'
        lanes = tuple(int(lane=='B') for lane in 'ABBB'+choice[0])
        family = key+'/'+t.CODES[m]
        action,observed,busy = coverage(row,lanes,[l,r],clock)
        counters[family].update(trials=1,mixed=int(any(busy.values())),overlap=sum(busy.values()))
        group.append((m,action,observed,busy))
        if serial%6!=5:
            continue
        check(sorted(g[0] for g in group)==[0,0,1,1,2,3])
        total += 1
        arms = {}
        for mode,work,records,overlap in group:
            if mode<2:
                continue
            arm = t.CODES[mode]
            dest = counters[key+'/'+arm]
            flags = {}
            for pos in range(9):
                side,begin,math,end = work[pos]
                arrival,issued,mask,registered = records[pos][5:]
                dt = registered-begin
                limits = [data[pos][3]-data[pos][1] for control,data,_,_ in group if control<=1]
                check(len(limits)==4)
                early = dt<LIMIT and registered<end
                strict = early and dt<min(limits)
                name = key+'/'+arm
                clock[name+'/delivery'].append(arrival-begin)
                clock[name+'/registered'].append(dt)
                clock[name+'/processing'].append(registered-arrival)
                dest.update(n=1,late_at_intake=arrival>=end,late_processing=arrival<end<=registered,
                    early=early,strict=strict,within_250=dt<LIMIT,
                    deviations=mask!=source['controls'][key][j][pos])
                if pos in (0,1):
                    dest.update(first=1,first_early=early,first_strict=strict)
                if pos<4:
                    continue
                good = mask==1
                flags[pos] = (good and strict,good and early,overlap[pos])
                dest.update(suffix=1,correct=good,excluded=not mask&1,uncertain=not good and bool(mask&1),
                            early_suffix=early,strict_suffix=strict,correct_early=good and early,
                            correct_strict=good and strict,active=overlap[pos],
                            active_correct_strict=overlap[pos] and good and strict)
            arms[arm] = flags
        for pos in range(4,9):
            old,new = arms['shared'][pos],arms['split'][pos]
            for k,field in enumerate(('strict','actual')):
                for sample in ['all']+(['joint'] if old[2] and new[2] else []):
                    pairs['/'.join((key,field,sample))].update(n=1,both=old[k] and new[k],
                        neither=not old[k] and not new[k],lost=old[k] and not new[k],
                        gained=new[k] and not old[k])
    check(total==900 and digest(t.DEST)==pin)
    for name,row in counters.items():
        check(row['trials']==(450 if name.endswith(('shared','split')) else 900))
        if 'suffix' in row:
            check(row['suffix']==2250 and row['n']==4050)
            check(row['correct']+row['uncertain']+row['excluded']==2250)
            row['passed'] = row['correct_strict']>=1800 and row['excluded']<=112
    return dict(pin=pin,conditions=counters,paired=pairs,
                ns={k:describe(vals) for k,vals in clock.items()})


if __name__=='__main__':
    check(len(sys.argv) in (2,3) and sys.argv[2:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,audit(sys.argv[1]),len(sys.argv)==3))
