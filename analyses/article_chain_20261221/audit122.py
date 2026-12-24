"""Reconstruct the five decisions from the measured 121 prefixes, without labels.

Usage: python -B audit122.py ROOT [single|bursts]
No output file is created. The elapsed times are checked for coverage and
positivity only. They are not deterministic and are not part of the code seal.
"""
from collections import Counter
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import score121 as s
from score121 import require, STEP, HERE, sha

RULES=('same','fresh','recent','refresh','short')
LAG=10_000_000
TICKS=range(4,481)


def valid(code):
    return type(code) is int and 0<=code<=6


def support(tick,batch,packet):
    """Validate the strictly available prefix before testing lower bounds."""
    limit=tick*STEP-LAG
    require(len(packet['parts'])==2 and packet['until']==limit,'snapshot clock')
    start=(tick-1)/20
    latest=-1.
    for event in batch:
        when,receipt=event['occurred_s'],event['received_s']
        require(0<=when<=receipt<tick/20 and (tick==4 or receipt>=start),'event outside batch')
        latest=max(latest,when)
    stamps=[]
    for part in packet['parts']:
        if part is None:
            continue
        tail=[stamp for stamp,_ in part['tail']]
        require(type(part['count']) is int and len(tail)==min(4,part['count'])
                and tail==sorted(tail) and all(type(t) is int and 0<=t<limit for t in tail),
                'client tail')
        stamps.extend(tail)
    return None not in packet['parts'],latest>=start and max(stamps,default=-1)>=limit-STEP


def classify(past,message,top,prob,mix,veto):
    """Rescan only old observations. No predicted output is in past."""
    tick,batch,packet,renew,ten,ok=message
    require(type(ok) is bool and all(map(valid,(renew,ten,top,mix,veto)))
            and veto in (ten,6) and type(prob) is int
            and ((ok and top<6 and 0<=prob<=1_000_000)
                 or (not ok and (top,prob,ten,mix)==(6,-1,6,6))),'121 inputs')
    complete,new=support(tick,batch,packet)
    same=complete and ok and ten==6 and mix==top and prob>500_000
    if not same or not new:
        return [mix if same else veto]+[veto]*4
    # A missing service window breaks confirmation but does not erase the
    # earlier series or a still recent signal of phase 3 on either channel.
    last=past[-5:]
    recent=next((q if seen else 6 for q,_,seen in reversed(last)
                 if q!=6 or not seen),6)==mix
    if not recent or (mix==0 and any(3 in (q,r) for q,r,_ in last)):
        return [mix,mix,mix if recent else veto,veto,veto]
    # Age from the earliest ten of the current contiguous run of definite
    # labels in a prefix with abstentions removed. Keep original tick indices.
    changes=[j for j,(q,_,_) in enumerate(past) if q not in (6,mix)]
    first=next(j for j in range(1+max(changes,default=-1),len(past)) if past[j][0]==mix)
    age=len(past)-first
    return [mix]*3+[mix if age<=n else veto for n in (24,5)]


def check_stream(answers,updated,messages,saved):
    require(type(saved) is list and len(saved)==3,'stream format')
    digest,packed,clock=saved
    codes,cost=s.m.decode(packed),s.m.decode(clock)
    require(type(codes) is type(cost) is list and len(codes)==len(cost)==len(TICKS)
            and all(type(n) is int and n>0 for n in cost),'timing coverage')
    prior=[]
    seal=sha256()
    totals=Counter()
    for tick,message,raw,m,v,row in zip(TICKS,messages,updated,answers['mix'],
                                         answers['veto'],codes,strict=True):
        require(message[0]==tick and m[0]==v[0]==tick*STEP and m[3]==v[3]==0
                and raw[6]==int(message[-1]),'unaligned source')
        top,prob=raw[-2:]
        mix,veto=m[4],v[4]
        expected=classify(prior,message,top,prob,mix,veto)
        require(type(row) is list and all(map(valid,row)) and row==expected,
                f'unexpected decision at tick {tick}: expected {expected}, found {row}')
        seal.update(s.m.pack([*message,top,prob,mix,veto,tick==480]))
        seal.update(s.m.pack(expected))
        prior.append((message[4],message[3],message[5]))
        totals.update(name for name,code in zip(RULES,row,strict=True) if code!=veto)
    require(seal.hexdigest()==digest,'stream seal')
    return totals


def audit(root,mode):
    require(mode in s.m.MODES,'schedule')
    name=mode+'122_trace'
    path=HERE/(name+'.json')
    pin=sha(path)
    doc=s.z.read(name)
    names=('PLAN122.md','measure122.py','score121.py','order122.py',
           '../../experiments/article2-attack-state-lab-v02/phase_refresh.py',
           mode+'121_trace.json')
    require(doc['mode']==mode and len(doc['runs'])==216 and doc['names']==list(RULES),
            'schedule, columns or population')
    require(doc['files']=={key:sha(HERE/key) for key in names},'plan or input changed')
    group,_=s.restore(root,mode)
    counts=Counter()
    for (_,answers,updated,messages),saved in zip(group,doc['runs'],strict=True):
        counts.update(check_stream(answers,updated,messages,saved))
    require(pin==sha(path),'changed trace')
    return dict(mode=mode,sha256=pin,streams=len(group),ticks=len(group)*len(TICKS),
                decisions=len(group)*len(TICKS)*len(RULES),
                additions_vs_veto={name:counts[name] for name in RULES})


if __name__=='__main__':
    folder,*args=sys.argv[1:]
    require(len(args)<=1,'usage: audit122.py ROOT [single|bursts]')
    with localcontext() as ctx:
        ctx.prec=60
        for condition in args or s.m.MODES:
            print(audit(Path(folder),condition),flush=True)
