"""Independently recover the stopping point for every recorded arithmetic task."""
from base64 import b64decode
from collections import Counter, defaultdict
from itertools import accumulate, product
import json
from pathlib import Path
from statistics import median
import sys
import zlib
import capture278 as c
from capture278 import HERE, check

DEST=HERE/'score278.json'
LOCK='99a5f2afcd2b446a7054bed9a6f2297c29adb1c807ec30d0aa4a9169f7b8e247'


def cases():
    index=0
    for job,(width,waits,length,cycles) in enumerate(
            product((1,2,3),range(5),range(1,6),(1,2)),1):
        for cycle in range(1,cycles+1):
            pages=[]
            parts=[]
            for j in range(length):
                index+=1
                part=(job+j%width)%3
                parts.append(part)
                first=1000*job+100*cycle+20*part
                pages.append(list(range(first,first+16,2)))
                yield index,parts[:],pages[:]


def outcome(pages,target):
    # Positive pages, independent full scan. The first qualifying index is
    # established after the fact. No score imports the observer's arithmetic.
    check(all(len(p)==8 and all(type(v) is int and v>0 for v in p) for p in pages))
    totals=list(accumulate(map(sum,pages)))
    pos=next(i for i,t in enumerate(totals,1) if t>=target)
    return pos,totals


def control(normal,old):
    counts=defaultdict(Counter)
    check(normal.keys()==old.keys())
    for key,all_rows in normal.items():
        step=int(key.split('/')[1])
        for (verdict,new),base in zip(all_rows,old[key],strict=True):
            check(verdict==(1 if step<=250 else 0))
            check(new==(base|1 if verdict else base))
            for k in (key,'all'):
                counts[k].update(n=1,supported=verdict==1,before=base==1,
                    correct=new==1,excluded_before=not base&1,excluded=not new&1,
                    ambiguous=new.bit_count()>1,changed=base!=new)
    check(counts['all']['n']==13500 and counts['all']['excluded_before']==4248)
    return counts


def evaluate(raw,old):
    check(raw['modes']==list(c.MODES))
    check(raw['corporate'] is raw['real_incident'] is None)
    pairs=Counter()
    stats=defaultdict(lambda:defaultdict(Counter))
    timings=defaultdict(list)
    repeat=Counter()
    by_class=defaultdict(Counter)
    early=Counter()
    use=Counter()
    selected=((idx,parts,pages) for idx,parts,pages in cases() if len(parts)>1)
    for (idx,parts,base),(i,mask,cap,plan,two) in zip(selected,raw['pairs'],strict=True):
        check((idx,parts,old['reason/150'][idx-1])==(i,plan,mask))
        check(cap==sum(map(sum,base[:-1])) and len(two)==2)
        good=Counter()
        sides=set()
        for case in two:
            pages,guess,arms,clocks,applied,alternate,x,y,age,age2,other,total=case
            pos,series=outcome(pages,cap)
            j=len(parts)-1
            check(pages[:j-1]==base[:j-1] and pages[-1]==base[-1])
            check(pages[j-1][1:]==base[j-1][1:] and base[j-1][0]-pages[j-1][0] in (0,1))
            check(series[pos-1]==applied and series[-1]==alternate)
            check(x==y==series[-2] and {x,other}=={cap-1,cap})
            check(other==two[1-len(sides)][6] and total==two[1-len(sides)][4])
            check(min(age,age2)>0)
            truth=1 if pos==j+1 else 2
            sides.add(truth)
            key='needed' if truth==1 else 'satisfied'
            check(guess==arms[0])
            before,after,issued,read,done,end=clocks
            check(0<=issued<=read<=done<=end and min(before,after)>=0)
            timely=issued<read and done<min(end,250000000)
            strict=timely and done<min(before,after)
            for k,v in zip(('before','after','issued','received','registered','end'),clocks):
                timings[k].append(v)
            for name,(need,phases) in zip(c.MODES,arms,strict=True):
                check(need in (0,1,2) and phases==(mask|int(need==1)))
                ok=need==truth
                stats[name][key].update(n=1,correct=ok,error=bool(need and not ok),
                                        unknown=not need,changed=phases!=mask)
                good[name]+=ok
            correct=guess[0]==truth
            repeat.update(n=1,correct=correct,tie=issued==read,late=done>=end,
                          in_job=timely and correct,controlled=strict and correct,
                          actually_longer=end>max(before,after))
            by_class[key].update(n=1,tied=read==issued,late=done>=end,
                                 correct=correct,in_job=timely and correct,
                                 controlled=strict and correct)
            limit=min(before,after,end,250000000)
            early.update(issued_in_time=issued<limit,
                         received_in_time=read<limit,registered_in_time=done<limit,
                         equal_deadline=done==limit)
            good['in_job']+=timely and correct
            good['controlled']+=strict and correct
            # A full-sum consumer always needs the last positive page.
            use.update(n=1,threshold_ok=correct,full_ok=guess[0]==1,
                       usage_changes_truth=pos!=len(parts),both_ok=correct and guess[0]==1)
        check(sides=={1,2})
        for name,value in good.items():
            pairs[name]+=value==2
        pairs['n']+=1
    check(pairs['n']==450 and repeat['n']==900)
    passed={name:5*pairs[name]>=4*pairs['n'] and all(
        5*r['correct']>=4*r['n'] and 20*r['error']<=r['n'] for r in results.values())
        for name,results in stats.items()}
    return dict(classes=stats,pairs=pairs,changed_use=use,clocks=repeat,
                timing_by_class=by_class,earliest_deadline=early,
                median_ns={k:median(v) for k,v in timings.items()},
                correct_auxiliary_only=passed)


def score():
    check(c.digest(c.DEST)==LOCK)
    raw=json.loads(zlib.decompress(b64decode(c.DEST.read_bytes().strip(),validate=True)))
    check(raw['pins']==c.pins())
    old=c.baselines()
    return dict(seal=LOCK,scorer=c.digest(Path(__file__)),corporate=None,phase_pairs=None,
                nominal=control(raw['normal'],old),matched=evaluate(raw,old))


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    raw=c.book.pack(score())
    if sys.argv[1:]:
        with DEST.open('xb') as f:
            f.write(raw)
    check(DEST.read_bytes().replace(b'\r\n',b'\n')==raw)
    print(c.digest(DEST))
