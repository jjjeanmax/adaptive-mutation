"""Calculated follow-up: fixed offer order and actual acceptance by the job owner."""
from collections import Counter, defaultdict
from pathlib import Path
from random import Random
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score348 as judge
from live348 import z,check,OBS,USE,offer,Receiver,choose,estimate,METHODS,comparative
OUT=HERE/'results348b.json'


def corrected(c,s,j):
    original=offer(c,0,j)
    if not s:
        return original
    rng=Random(311990+c*17+j)
    k=rng.randrange(6)
    price,a,b=original[k]
    original[k]=(price%14+1,a,b)
    return original


def repair():
    before,after=judge.verified(OBS),judge.verified(USE)
    results,groups=defaultdict(Counter),defaultdict(dict)
    diff=Counter()
    for entry,record in zip(before,after,strict=True):
        c,s,r,mode,goal,action,aux=record
        if mode!='stable':
            continue
        sink=Receiver(c,r)
        events=[]
        for j,(at,rows,accepted,selected) in enumerate(entry[0]):
            actual=corrected(c,s,j)
            avail=sink.accept(actual)
            check(avail==accepted and [list(t) for t in offer(c,s,j)]==rows)
            ix=choose(actual,avail,goal,aux[-1],False)
            if s==0:
                check(ix==selected)
            elif goal==0:
                delta=[a!=b for a,b in zip(actual,corrected(c,0,j))]
                check(sum(delta)==1)
                diff['offered'+str(r)]+=1
                diff['visible'+str(r)]+=any(delta[i] for i in avail)
            events.append(z.Commit(b'v',j,at,tuple(z.Option(*x) for x in actual),frozenset(avail),ix))
        answers=estimate(tuple(events),b'v',entry[3])
        if s==0:
            check(list(answers)==entry[1])
        q=judge.MAP[action]
        for name,value,old in zip(METHODS,answers,entry[1],strict=True):
            for prefix in ('all','sr'+str(s)+str(r),'q'+str(q.bit_length()-1)):
                results[name+'/'+prefix].update(n=1,exact=q==value,excluded=not q&value,
                    multiple=value.bit_count()>1,different=old!=value)
            groups[name,c,s,r][q]=value==q
    paired=defaultdict(Counter)
    for (name,c,s,r),values in groups.items():
        check(set(values)==set(judge.MAP))
        paired[name].update(n=1,triple=all(values.values()),
                            q03=values[1] and values[8],q05=values[1] and values[32])
    return dict(coverage=diff,results=results,paired=paired)


class Order:
    def __init__(self,scope,data,axis):
        self.scope=scope
        self.desired=sum((i+1)*v for i,v in enumerate(data[axis-1]))
        self.inbox=[]

    def deliver(self,scope,value):
        self.inbox.append((scope,value))

    def accept(self):
        return [(s,v) for s,v in self.inbox if s==self.scope and v==self.desired]


def mark(scope,axis,data):
    # Provider and consumer compute the same aggregate independently.
    a,b,c,d=data[axis-1]
    return scope,a+2*b+3*c+4*d


def menu(rep,receiver,width):
    rng=Random(6284+rep)
    target=[1,2]*3
    rng.shuffle(target)
    result=[]
    sink=Receiver(1000+rep,receiver)
    for j in range(6):
        rows=offer(1000+rep,0,j)
        active=sink.accept(rows)
        if width:
            pair=[(4,0,0),(6,width,0) if target[j]==1 else (6,0,width)]
            rng.shuffle(pair)
            for i,k in enumerate(active):
                rows[k]=pair[i%2]
        result.append((rows,active))
    return result


def decide(scope,log,confirmed):
    if not confirmed:
        return dict(fixed=z.TRIPLE,robust=z.TRIPLE,direct=z.TRIPLE)
    return dict(fixed=z.infer(log,scope,10).roles,
                robust=z.infer(log,scope,10,errors=1).roles,
                direct=comparative(log,True))


def completed():
    stats=defaultdict(Counter)
    pairs=defaultdict(dict)
    rng=Random(1234581)
    records=Counter()
    for rep in range(32):
        doc=[rng.sample(range(100,99999),4) for _ in range(2)]
        for axis in (1,2):
            for r in (0,1):
                scope=rng.randbytes(16)
                owner=Order(scope,doc,axis)
                # The queue contains a wrong version as well as a matching item.
                # Initial accepted choice is common to the two roles.
                initial=menu(rep,r,0)
                shared=tuple(choose(rows,active,axis,2+rep%6,False) for rows,active in initial)
                check(len(shared)==6)
                owner.deliver(*mark(b'obsolete',axis,doc))
                check(not owner.accept())
                owner.deliver(*mark(scope,axis,doc))
                check(len(owner.accept())==1)
                records['accepted']+=1
                for width in (0,3,4):
                    choices=menu(rep,r,width)
                    same={}
                    for mode in ('stable','error','half','unseen','late','repeat','stop'):
                        for extra in (False,True):
                            wanted=axis if extra else 0
                            # An audit consumes the same fields when the client has
                            # no receipt yet, or requires a second computation.
                            use=axis if mode in ('late','repeat') else wanted
                            if mode=='stop':
                                use=0
                            log=[]
                            for j,(rows,active) in enumerate(choices):
                                ix=choose(rows,active,use,2+rep%6,mode=='error' and j==2)
                                if mode=='half' and j%2:
                                    continue
                                log.append(z.Commit(scope,j,j,tuple(z.Option(*x) for x in rows),
                                                    frozenset(active),ix))
                            signature=tuple(log)
                            # Solve the previous identical audit period separately.
                            history=tuple(z.Commit(scope,j,j,tuple(z.Option(*x) for x in rows),
                                frozenset(active),ix) for j,((rows,active),ix)
                                in enumerate(zip(initial,shared,strict=True)))
                            if mode=='stable':
                                same[extra]=signature
                            if mode in ('late','repeat','stop'):
                                check(signature==same[mode!='stop'])
                            # The owner registered the result. In 'late' the
                            # client has not seen it. In 'unseen' only the
                            # observer's record of it was lost.
                            answers=decide(scope,signature,bool(owner.accept()) and mode!='unseen')
                            answers['ignore_close']=z.infer(signature,scope,10).roles
                            answers['prior']=z.infer(history,scope,10).roles
                            truth=judge.MAP[wanted]
                            for alg,v in answers.items():
                                name=f'{width}/{mode}/{alg}'
                                stats[name+'/q'+str(truth.bit_length()-1)].update(
                                    n=1,exact=v==truth,excluded=not v&truth,
                                    multiple=v.bit_count()>1)
                                pairs[name,rep,r,axis][extra]=truth==v
                            # The identical final response includes the required audit result.
                            total=sum(map(sum,doc))
                            output=(total,tuple(doc[0]),tuple(doc[1]))
                            check(output[axis]==tuple(doc[axis-1]))
                            if extra:
                                extra_result=mark(scope,axis,output[1:])
                                check(extra_result==owner.accept()[0])
                            records['jobs']+=1
    matches=defaultdict(Counter)
    for (name,rep,r,axis),out in pairs.items():
        check(len(out)==2)
        matches[name].update(n=1,complete=all(out.values()))
    return dict(records=records,results=stats,pairs=matches)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    raw=(json.dumps(dict(slot=repair(),orders=completed()),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    check(raw==OUT.read_bytes())
    print(judge.sha256(raw).hexdigest())
