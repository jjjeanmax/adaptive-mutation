"""Audit executor timeline, request scope and scores, then join archive outcomes."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import base64
import random
import sys
import zlib
sys.path.insert(0,str(Path(__file__).resolve().parent))
import channel110 as exp
from paired109 import rebuild
from verify109 import ordered, s, p, read, require, HERE, sha, stats, pack


def unpack(blob):
    raw=iter(zlib.decompress(base64.b64decode(blob,validate=True)))
    def get():
        num=0
        for shift in range(0,63,7):
            digit=next(raw,None)
            require(digit is not None,'truncated clock')
            num+=(digit&127)<<shift
            if digit<128:
                return num
        raise ValueError('invalid timer')
    zero=0
    data=[]
    for _ in range(477):
        zero+=get()
        row=[zero]
        for lane in (0,1):
            received=get()
            arrived=received+get()
            times=[]
            for _ in range(get()):
                stamp=get()
                start=stamp+get()
                times.append((stamp,start,start+get()))
            row.append((received,arrived,times))
        data.append(row)
    require(next(raw,None) is None,'excess clock data')
    return data


def keys(n,pair,mode):
    by_time=sorted((e['received_s'],j,i) for j,run in enumerate(pair)
                   for i,e in enumerate(run['events']) if e['received_s']<24)
    rng=random.Random(1093000+n)
    result=[[[],[]] for _ in range(477)]
    moved=0
    for i,(t,j,_) in enumerate(by_time):
        swap=rng.random()<.1
        moved+=swap
        dest=1-j if swap and mode=='upstream' else j
        result[max(0,int(t*20)-3)][dest].append(str(i))
    return result,moved


def summarize(series):
    a=sorted(series)
    n=len(a)
    return dict(n=n,min_ns=a[0],max_ns=a[-1],median_twice_ns=a[(n-1)//2]+a[n//2],
                p99_ns=a[(99*n+99)//100-1])


def audit(n,pair,mode,saved,ref,clocks,counts):
    k,conflicts,digest,pins,raw,proof,compressed=saved
    matrix,moved=keys(n,pair,mode)
    require(n==k==ref[0] and moved==ref[1]['draws'] and digest==ref[2],'input')
    require(conflicts==(0 if mode=='upstream' else moved),'disagreement')
    rows,control=p.decode(raw),p.decode(ref[4])
    require(len(rows)==len(control)==477 and pins==ref[3] and
            all(r[2:]==c[2:] for r,c in zip(rows,control,strict=True)),'changed decisions')
    counts.update(disagreed=conflicts,wrong_channel=moved-conflicts)
    timeline=unpack(compressed)
    require(exp.compact(timeline)==compressed,'clock encoding')
    h=sha256()
    serial=[0,0]
    prev=0
    for i,(batch,record,cycle) in enumerate(zip(matrix,timeline,rows,strict=True)):
        start,*lanes=record
        require(start>=prev,'tick overlap')
        prev=start+cycle[1]
        submitted=[]
        began=[]
        for j in ((0,1) if (i+n)%2==0 else (1,0)):
            received,arrival,times=lanes[j]
            require(0<received<=arrival<=cycle[0] and len(times)==len(batch[j]),'scope')
            pending=[]
            done=[]
            for key,(issued,read_start,end) in zip(batch[j],times,strict=True):
                serial[j]+=1
                require(0<issued<=received and issued<read_start<=end<=arrival,'order')
                if mode!='free':
                    require(received<read_start,'late notice')
                counts.update(calls=1,early=int(received<read_start),equal=int(received==read_start))
                clocks['before'].append(read_start-received)
                clocks['wait'].append(read_start-issued)
                clocks['return'].append(arrival-issued)
                row=[f's{n:011d}',p.LANES[j],1,key,serial[j],start+issued]
                pending.append(row)
                done.append([row,start+read_start,start+end,128])
            if times:
                submitted.append(received)
                began.append(times[0][1])
                require(max(t[0] for t in times)<times[0][1] and
                        all(x[2]<=y[1] for x,y in zip(times,times[1:])),'batch order')
            h.update(pack([i+4,j,pending,done]))
        if len(submitted)==2:
            counts.update(dual=1,dual_early=int(max(submitted)<min(began)))
        clocks['round'].append(cycle[1])
    require(proof==h.hexdigest() and sum(serial)==ref[1]['seen'],'executor records')
    _,common,_=s.timed([r[:2]+r[2] for r in control])
    return rebuild(rows,pins,common)


def joint(n,pair,saved,ref,clocks,counts,ledger_hash):
    from phase_order_match import Order
    from orders110 import pin
    require(len(saved)==9 and saved[7]==0,'mirror')
    marks=p.decode(saved[8])
    records=unpack(saved[6])
    require(len(marks)==477,'gates')
    actual,moved=keys(n,pair,'upstream')
    planned,_=keys(n,pair,'free')
    ledger=[]
    seen=set()
    for i,(real,expected,clock,gate) in enumerate(zip(actual,planned,records,marks,strict=True)):
        base,*lanes=clock
        require(type(gate) is int and max(x[0] for x in lanes)<=gate<=min(x[1] for x in lanes),'gate clock')
        claims={call:j for j,keys0 in enumerate(expected) for call in keys0}
        ledger.append([Order(f's{n:011d}',p.LANES[claims[k]],1,i+4,k)
                       for k in sorted(claims,key=int)])
        for j,(_,_,times) in enumerate(lanes):
            for key,(_,start,_) in zip(real[j],times,strict=True):
                require(start>gate and key in claims and key not in seen,'gate')
                seen.add(key)
                counts.update(prechecked=1,retained=int(claims[key]==j))
                clocks['joint_lead'].append(start-gate)
        clocks['match_complete'].append(gate)
    require(pin(ledger)==ledger_hash and moved==saved[1]==ref[1]['omitted']
            and len(seen)==ref[1]['seen'],'precommit')
    # The stored executor proof names the actual, possibly misrouted channels.
    # Their decision hash must instead match the omitted-event control.
    row=saved[:7]
    row[1]=0
    return audit(n,pair,'upstream',row,ref,clocks,counts)


def compare(folder,mode):
    name=mode+'110_trace'
    raw=read(name)
    if mode=='barrier':
        from barrier110 import FILES
        ledger=read('orders110_result')
        require(len(ledger)==108,'ledger count')
        old='conflict'
    else:
        FILES=exp.PINS
        old='shared' if mode=='upstream' else 'split'
    require(raw['mode']==mode and raw['files']=={k:sha(HERE/k) for k in FILES},'source')
    require(sha(HERE/(old+'109_trace.json'))==read('verify109_result')['traces'][old],'control')
    control=read(old+'109_trace')
    prev=read(old+'109_result')
    clocks=defaultdict(list)
    counts=Counter()
    values=[]
    for i,(pair,a,b) in enumerate(zip(ordered(folder),raw['runs'],control['runs'],strict=True)):
        if mode=='barrier':
            obs=joint(i,pair,a,b,clocks,counts,ledger[i])
        else:
            obs=audit(i,pair,mode,a,b,clocks,counts)
        values.append((pair,obs))
    if mode=='barrier':
        require(counts['prechecked']==counts['calls']==counts['retained']+counts['wrong_channel']
                and counts['dual']==counts['dual_early'],'joint coverage')
        counts['mirror_disagreements']=counts.pop('disagreed')
        counts['order_disagreements']=counts['wrong_channel']
    require(len(values)==108 and counts['calls']==254931,'population')
    outputs={}
    for m in p.METHODS:
        tables={}
        for view,j,pad in [('raw',0,0),('common',1,0),('delay5',0,s.PAD)]:
            data=[(pair[0]['profile'],[stats.reference(r) for r in pair],
                   [r['scenario']==0 for r in pair],[{m:v[m][j]} for v in obs])
                  for pair,obs in values]
            tables[view]=s.per_method(data,m,pad)
        require(tables['common']==prev['results'][m]['0'],'control results')
        outputs[m]=tables
    return dict(control=old,counts=counts,results=outputs,trace=sha(HERE/(name+'.json')),
                clocks={k:summarize(v) for k,v in clocks.items()})


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    require(mode in exp.MODES+('barrier',),'mode')
    result=compare(Path(folder),mode)
    print(mode,result['counts'])
    for rule,views in result['results'].items():
        v=views['raw']
        print(rule,v['passed'],v['totals']['hit'],v['totals']['wrong'],v['alerts'])
    stats.write(mode+'110_result',result,flags)
