"""Cross-check by finite differences of the original untagged arithmetic, after commit."""
from collections import Counter,defaultdict
from pathlib import Path
import sys
import live210b as m
from live210b import x,t,p,HERE,check
from score209b import summary,LIMIT
from phase_request_contribution import assess, Evidence, Mandate

SEAL = '8a5104691bed51abe35f2aff1c422840f0c54d5195a09a0a900c101f1f3fcb5f'


def verified(bits):
    # Independent expansion from four pair selections, least significant first.
    out = []
    for side in format(bits,'04b')[::-1]:
        out.extend([1,0,1,0] if side=='0' else [0,1,0,1])
    return tuple(out)


def stress(k,row,contract,ref):
    _,times,raw,packed,counts,flag,value,left,right = row
    work = x.work(k)
    receipt = x.Receipt(work,times[2],times[3],raw)
    grant = x.Grant(work,'local_sum',1,True)
    mandate = Mandate(grant,times[0],contract)
    event = Evidence(work,grant.target,times[6],packed,tuple(counts),True)
    params = dict(expected=work,opened=times[2],receipt=receipt,mandate=mandate,
                  current=grant,record=event,values=m.VALUES,cut=times[7],trusted=True)
    check(assess(**params)==(flag,left,right))
    other = tuple(1-v for v in ref) if contract==ref else contract
    fake = value*9**16+sum(a*9**j for j,a in enumerate(other))
    new_order = mandate._replace(counts=other if contract==ref else ref)
    for reason,patch in [
        ('missing',dict(record=None)),
        ('other_work',dict(record=event._replace(work=x.work(k^1)))),
        ('changed_tag',dict(record=event._replace(packed=fake))),
        ('expired',dict(cut=times[2]+LIMIT)),
        ('revoked',dict(current=grant._replace(present=False))),
        ('wrong_order',dict(mandate=new_order)),
        ('zone_changed',dict(record=event._replace(local=False))),
        ('common',dict(record=event._replace(packed=fake,counts=other)))]:
        yield reason,assess(**{**params,**patch})


def audit(samples,uses):
    check(len(samples)==1024 and len(uses)==2048)
    totals = defaultdict(Counter)
    times = defaultdict(list)
    faults = defaultdict(Counter)
    prev = 0
    for i,((rows,changes),(order,actual,rep)) in enumerate(zip(samples,m.schedule(),strict=True)):
        check(len(rows)==2 and len(changes)==16)
        ref = tuple(x-172 for x in changes)
        check(ref==verified(actual))
        matched = ref==verified(order)
        case = 'agreed' if matched else 'different'
        for side,row in enumerate(rows):
            k,stamps,raw,packed,counts,flag,value,left,right = row
            check(k==2*i+side and all(type(v) is int for v in stamps))
            written = uses[k]
            check(written[:4]==[k,value,left,right] and value==172)
            registered,begin,opened,issued,start,prepared,seen,cut,ready,write,end = stamps
            check(prev<=registered<begin<=opened<issued<=start<=prepared<=seen<=cut<=ready<=write
                  <=written[4]<=end and type(raw) is int and 1<=raw<=63)
            prev = end
            active = side==rep%2
            arm = 'active' if active else 'plain'
            times[arm+'_to_write'].append(write-opened)
            times[arm+'_total'].append(end-opened)
            if not active:
                check(packed is flag is None and counts==[0]*16 and raw==left==right)
        row,control = rows[rep%2],rows[1-rep%2]
        k,ts,raw,packed,counts,flag,value,left,right = row
        check(all(type(v) is int for v in counts) and type(packed) is int)
        check(packed==value*9**16+sum(x*9**j for j,x in enumerate(ref)))
        check(tuple(counts)==ref and value==sum(a*b for a,b in zip(m.VALUES,ref,strict=True)))
        check(raw==control[2] and left==raw|1 and right==(1 if flag else left))
        registered,begin,opened,issued,start,prepared,seen,cut,ready,write,end = ts
        check(flag is None or type(flag) is bool)
        duration = ready-opened
        base = control[1][9]-control[1][2]
        timely = ready<write and duration<LIMIT
        strict = timely and duration<base
        for key,v in (('prepare',prepared-start),('compute',seen-prepared),('assess',ready-cut),
                      ('issue',issued-opened),('answer',duration),('overhead',duration-base)):
            times[key].append(v)
        for tag in ('all',case,'order_'+str(rep%2)):
            totals[tag].update(n=1,match=int(matched),raw_q4=int(raw==16),
                composition=int(flag==matched),missing=int(flag is None),
                correct_before_write=int(flag==matched and timely),
                correct_before_plain=int(flag==matched and strict),
                equal=int(ready==write),early_control=int(duration<base),limit=int(duration<LIMIT),
                trial_q0=int(right==1),trial_excluded=int(not right&1),
                trial_timely_q0=int(right==1 and timely),trial_strict_q0=int(right==1 and strict),
                primary_q0=int(left==1),primary_excluded=int(not left&1))
        for name,f in stress(k,row,verified(order),ref):
            faults[name].update(n=1,unavailable=int(f.agreement is None),
                incorrect=int(f.agreement is not None and f.agreement!=matched),
                false_match=int(f.agreement is True and not matched),trial_q0=int(f.trial==1))
    return dict(counts=totals,posthoc=faults,ns={k:summary(v) for k,v in times.items()},
                independent_incidents=None)


def run():
    check(m.digest(HERE/'live210b.json')==SEAL)
    doc = p.c.read('live210b')
    check(doc['pins']==m.pins())
    return dict(seal=SEAL,**audit(t.unpack(doc['observed']),t.unpack(doc['uses'])))


if __name__=='__main__':
    t.save('score210b',run(),sys.argv[1:])
