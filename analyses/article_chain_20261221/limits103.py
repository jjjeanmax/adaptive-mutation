"""Post-hoc exact bounds for a single competing score cutoff, at fixed emission times."""
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score102 as r
from choose103 import select

MAX = 1_000_001
METHODS = ('agree','three','both')


def bound(n,h,e,hits,errors):
    """Suppress a 4 iff p5 >= T. T is an integer number of millionths."""
    r.require(n>0 and 0<=len(hits)<=h and 0<=len(errors)<=e and h+e<=n
              and all(type(v) is int and 0<=v<MAX for v in hits+errors),'bad counts')
    spare = h-(4*n+4)//5
    remove = e-n//20
    lower = MAX+1 if spare<0 else (0 if len(hits)<=spare else sorted(hits,reverse=True)[spare]+1)
    upper = -1 if remove>len(errors) else (MAX if remove<=0 else sorted(errors,reverse=True)[remove-1])
    return dict(n=n,hit=h,wrong=e,allowed_loss=spare,required_removal=max(0,remove),
                suppressible_errors=len(errors),lower=lower,upper=upper)


def coverage(ranges):
    change = Counter({0:0,MAX+1:0})
    for left,right in ranges:
        if left<=right:
            change[left]+=1
            change[right+1]-=1
    count,steps=0,[]
    keys=sorted(change)
    for left,right in zip(keys,keys[1:]):
        count+=change[left]
        if steps and steps[-1][-1]==count:
            steps[-1][1]=right-1
        else:
            steps.append([left,right-1,count])
    return steps


def summarize(sets):
    low = max(sets,key=lambda a:a['lower'])
    high = min(sets,key=lambda a:a['upper'])
    groups = defaultdict(list)
    for a in sets:
        groups[(a['condition'],a['profile'],a['q'])].append(a)
    ranges = [(max(a['lower'] for a in rows),min(a['upper'] for a in rows))
              for rows in groups.values()]
    steps = coverage(ranges)
    def count(t):
        return sum(lo<=t<=hi for lo,hi in ranges)
    return dict(groups=len(ranges),constraints=len(sets),lower_witness=low,upper_witness=high,
                feasible=low['lower']<=high['upper'],max_pass=max(s[2] for s in steps),
                no_suppression=count(MAX),at_one_percent=count(10000),intervals=steps)


def collect(root):
    truth = r.s.records(root,'r06')
    evidence = {m:[[],[]] for m in METHODS}
    frozen = r.read('measured102_result')
    for cond in r.CONDITIONS:
        raw = r.read(cond+'102_clock')
        rows,pin = r.check_reference(cond)
        r.require(raw['prior']==pin and r.sha(r.HERE/(cond+'102_clock.json'))==
                  frozen['details'][cond]['trace'],'clock')
        cells=defaultdict(lambda:[0,0,0,[],[]])
        seen = set()
        for (uid,log),(other,clock,_) in zip(rows[36:],raw['runs'][36:],strict=True):
            r.require(uid==other and uid not in seen,'record')
            seen.add(uid)
            profile,ts,qs,_ = truth[uid]
            times = r.clock(clock)
            for i in range(len(log)):
                cut = r.START+i*r.STEP
                idx = bisect_left(ts,cut)-1
                q = qs[idx]
                stop = min(ts[idx+1],r.HORIZON) if idx+1<len(ts) else r.HORIZON
                for m in METHODS:
                    k,answer = select(log,i,m)
                    support = log[k][22]
                    for add in range(2):
                        end = times[k][2] + add*5_000_000
                        due = end<=cut+r.DUE
                        for kind in ('request','arrival'):
                            label = q
                            valid = due and end<stop
                            if kind=='arrival':
                                if end>=r.HORIZON:
                                    continue
                                label = qs[bisect_right(ts,end)-1]
                                valid = due
                            c=cells[m,add,profile,label,i%4,kind]
                            c[0]+=1
                            if label==answer and valid:
                                c[1]+=1
                                if answer==4:
                                    c[3].append(support)
                            elif label!=answer and answer!=6:
                                c[2]+=1
                                if answer==4:
                                    c[4].append(support)
        r.require(seen==set(truth) and len(cells)==len(METHODS)*2*3*6*4*2,'incomplete')
        for (m,add,p,q,g,k),c in sorted(cells.items()):
            evidence[m][add].append(dict(condition=cond,profile=p,q=q,offset_ms=g*50,
                clock=k,delay_ms=5*add,**bound(*c)))
    result = {}
    actual = r.read('total103_result')['r06']
    for m,(plain,delay) in evidence.items():
        result[m] = {}
        for name,rows in [('raw',plain),('delay5',delay),('joint',plain+delay)]:
            v = summarize(rows)
            if name!='joint':
                r.require(v['no_suppression']==sum(actual[m]['views'][name]['stable']),'control')
                if m=='both':
                    r.require(v['at_one_percent']==sum(actual['cautious']['views'][name]['stable']),
                              'one percent rule')
            result[m][name]=v
    return result


if __name__=='__main__':
    folder,*args = sys.argv[1:]
    result=collect(Path(folder))
    r.stats.write('limits103_result',result,args)
    for m,views in result.items():
        for k,v in views.items():
            print(m,k,v['lower_witness']['lower'],v['upper_witness']['upper'],v['max_pass'])
