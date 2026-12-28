"""Local arithmetic trials. The observer never receives future values or use labels."""
from base64 import b64decode, b64encode
from hashlib import sha256
import json
from pathlib import Path
import sys
from time import perf_counter_ns as now
import zlib

import ordinary247c as book

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_request_prefix_need import Scope, Request, Order, Prefix, evaluate

DEST = HERE/'records278.zb64'
SEAL = '1d171c7e41211360bd69020ad9f1f475cafa496746068a562cd3ae9e8316ff3a'
MODES = ('clean','list','none','late','task','version','receipt','wide',
         'wrong_receiver','wrong_ledger','both_wrong','stale','task_swap')


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation')


def digest(path):
    return sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()


def pins():
    return {p.name:digest(p) for p in (HERE/'PLAN278.md',Path(__file__),
        LAB/'phase_request_prefix_need.py',Path(book.__file__),book.DEST,
        HERE/'forecasts277b.json')}


def baselines():
    path=HERE/'forecasts277b.json'
    check(digest(path)==SEAL)
    data=json.loads(path.read_bytes())
    check(data['arms'][-1]=='retained')
    out={}
    for k,(encoded,n,pin) in data['normal'].items():
        stream=zlib.decompress(b64decode(encoded, validate=True))
        check(n==675 and sha256(stream).hexdigest()==pin and len(stream)==7*n)
        out[k]=stream[6::7]
    check(len(out)==20)
    return out


def scope(job,cycle):
    return Scope('local',str(job),str(cycle),'book',str(cycle),'accumulator')


def request(s,parts,j,t):
    return Request(s,j+1,str(j) if j else '',str(j+1),parts[j],t)


def snapshot(s,j,total,through):
    return Prefix(s,j,str(j) if j else '',total,total,through,through+1)


def total_at_receiver(chunks):
    value=0
    for part in chunks:
        for x in part:
            value+=x
    return value


def total_at_service(chunks):
    return sum(map(sum,chunks))


def advance(parts,cap):
    # The consumer closes a threshold task at the first qualifying prefix.
    seen=0
    for i,chunk in enumerate(parts,1):
        seen+=sum(chunk)
        if seen>=cap:
            return i,seen
    return None,seen


def normal_trial(data):
    out={k:[] for k in data}
    index=0
    total=0
    for job,(family,waits,length,cycles) in enumerate(book.design(),1):
        tasks=book.permitted(job,family,length,cycles)
        reg,receipts,delivered=book.execute(tasks,waits)
        total+=book.verify(tasks,waits,reg,receipts,delivered)
        for task in tasks:
            s=scope(job,task.cycle)
            ledger=book.issue_book(task)
            target=1+(length-1)*8*(1000*job+100*task.cycle+40+7)
            order=Order(s,target,task.sections,1,10**11)
            previous=[]
            for j,part in enumerate(task.sections):
                for k,raw in data.items():
                    step=int(k.split('/')[1])*1_000_000
                    t=(j+1)*step+20
                    call=request(s,task.sections,j,t)
                    through=t-step+1
                    # Receiver uses its actual preceding deliveries. The service
                    # recomputes from the ordered sections in its own copy.
                    x=snapshot(s,j,total_at_receiver(previous),through)
                    y=snapshot(s,j,total_at_service([ledger[h] for h in task.sections[:j]]),through)
                    answer=evaluate(raw[index],call,order,x,y)
                    absent=evaluate(raw[index],call,order,None,None)
                    check(absent==(0,raw[index]))
                    out[k].append(answer)
                previous.append(ledger[part])
                check((task.cycle,j,part,8,sum(ledger[part])) in delivered)
                index+=1
            check(advance(previous,target)[0]==length)
    check(index==675 and total==416665800)
    return out


def probes(mask,q,o,r,l,other):
    wrong=q.scope._replace(task='neighbor')
    narrow=lambda x:x._replace(lower=other,upper=other)
    wide=lambda x:x._replace(lower=o.target-1,upper=o.target)
    inputs={
        'clean':(r,l),'none':(None,l),'late':(r._replace(received=q.at),l),
        'task':(r._replace(scope=wrong),l),
        'version':(r._replace(scope=q.scope._replace(version='past')),l),
        'receipt':(r._replace(last='elsewhere'),l),'wide':(wide(r),wide(l)),
        'wrong_receiver':(narrow(r),l),'wrong_ledger':(r,narrow(l)),
        'both_wrong':(narrow(r),narrow(l)),
        'stale':(r._replace(through=q.at-250_000_001,received=q.at-2),l),
        'task_swap':(narrow(r)._replace(scope=wrong),narrow(l)._replace(scope=wrong))}
    guesses={key:evaluate(mask,q,o,x,y) for key,(x,y) in inputs.items()}
    guesses['list']=(1,mask|1) if q.part in o.parts else (0,mask)
    return tuple(guesses[k] for k in MODES)


def operation(state,values,cap):
    # Read the part and materialize it even after the consumer has stopped.
    data=tuple(value for value in values)
    return (state if state>=cap else state+sum(data)),data


def timed(mask,s,parts,j,cap,chunks):
    o=Order(s,cap,parts,now(),10**20)
    value=total_at_receiver(chunks[:j])
    r=snapshot(s,j,value,now())
    l=snapshot(s,j,total_at_service(chunks[:j]),now())
    # Replace the logical receipt delay by a real timestamp for live records.
    r=r._replace(received=now())
    l=l._replace(received=now())
    def control():
        t=now()
        cmd=request(s,parts,j,t)
        result=operation(value,chunks[j],cap)
        return now()-t,cmd,result
    before,_,a=control()
    start=now()
    cmd=request(s,parts,j,start)
    estimate=evaluate(mask,cmd,o,r,l)
    issued=now()
    msg=(cmd.token,estimate)
    token,decision=msg
    received=now()
    sink={}
    sink[token]=decision
    registered=now()
    b=operation(value,chunks[j],cap)
    end=now()
    after,_,c=control()
    check(a==b==c and sink[cmd.token]==estimate)
    check(o.received<=r.through<=r.received<start and o.received<=l.through<=l.received<start)
    check(start<=issued<=received<=registered<=end)
    return (cmd,o,r,l,estimate,
            [before,after,issued-start,received-start,registered-start,end-start],
            b[0])


def matched_trial(data):
    records=[]
    index=0
    for job,(family,waits,length,cycles) in enumerate(book.design(),1):
        for task in book.permitted(job,family,length,cycles):
            for j in range(length):
                mask=data['reason/150'][index]
                index+=1
                if j==0:
                    continue
                # One separate ordered book per counterfactual world. A repeated
                # section has one independent page for each ordinal.
                parts=task.sections[:j+1]
                # Fixed by the owner's nominal schedule before observing pages.
                initial=1000*job+100*task.cycle
                cap=8*sum(initial+20*v+7 for v in parts[:j])
                raw=book.issue_book(task)
                pages=[raw[v] for v in parts]
                key=scope(job,task.cycle)._replace(session='pair-'+str(index))
                # Both variants read the very same final page and have the same
                # address, target, request identities and positive page sizes.
                cases=[]
                for delta in (index%2,1-index%2):
                    chunks=list(pages)
                    chunks[j-1]=(pages[j-1][0]-delta,*pages[j-1][1:])
                    q,o,r,l,guess,clocks,actual=timed(mask,key,parts,j,cap,chunks)
                    other_pages=list(pages)
                    other_pages[j-1]=(pages[j-1][0]-(1-delta),*pages[j-1][1:])
                    neighbor=total_at_receiver(other_pages[:j])
                    other_now=request(key._replace(task='neighbor'),parts,j,q.at)
                    check(other_now[1:]==q[1:] and other_now.scope!=q.scope)
                    other_state=operation(neighbor,other_pages[j],cap)
                    check(other_state[0]==advance(other_pages,cap)[1])
                    predictions=probes(mask,q,o,r,l,neighbor)
                    check(predictions[0]==guess)
                    # In a second use the sink sums the full book, with no change
                    # to the observation. This is measured outside the timed path.
                    alternate=total_at_receiver(chunks)
                    cases.append([chunks,guess,predictions,clocks,actual,alternate,
                                  r.lower,l.lower,q.at-r.through,q.at-l.through,
                                  neighbor,other_state[0]])
                records.append([index,mask,cap,parts,cases])
    check(index==675 and len(records)==450)
    return records


def capture():
    stamp=pins()
    check(json.loads(book.DEST.read_bytes())==book.generate())
    data=baselines()
    normal=normal_trial(data)
    pairs=matched_trial(data)
    check(pins()==stamp)
    return dict(pins=stamp,modes=MODES,normal=normal,pairs=pairs,
                corporate=None,real_incident=None)


if __name__=='__main__':
    check(sys.argv[1:]==['--write'] and not DEST.exists())
    raw=book.pack(capture())
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(raw,9))+b'\n')
    print(digest(DEST))
