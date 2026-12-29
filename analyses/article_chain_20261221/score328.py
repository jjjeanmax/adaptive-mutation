"""Join the one local acquisition with the two worker traces after sealing."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
from statistics import median

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live328 as w
from live328 import check, digest

DEST = HERE/'scores328.json'
DUE = 250000000


def describe(a):
    s = sorted(a)
    return dict(n=len(s),minimum=s[0],median=median(s),maximum=s[-1],in_250=sum(t<DUE for t in s))


def verify(pin):
    check(len(pin)==64 and digest(w.DEST)==pin)
    doc = json.loads(w.DEST.read_bytes())
    check(doc['workers']==[digest(p) for p in w.OUT] and doc['pins']==w.pins())
    workers = [json.loads(p.read_bytes()) for p in w.OUT]
    stats = defaultdict(Counter)
    clocks = defaultdict(list)
    orders = defaultdict(set)
    check(len(doc['results'])==100)
    for i,(obs,left,right) in enumerate(zip(doc['results'],*workers,strict=True)):
        name = obs['case']
        check(name in w.NAMES and obs['alive']==[True,True])
        mode = stats[name]
        mode['pairs'] += 1
        orders[name].add(obs['order'])
        check(sorted(obs['order'])==list('AAABB'))
        check(len(obs['calls'])==(0 if name=='skip' else 9))
        check(len(obs['seen'])==(0 if name=='skip' else 2))
        planned = 'ABBB'+obs['order']
        for j,c in enumerate(obs['calls']):
            check(c[0]==int(planned[j]=='B') and c[1]==str(j))
            check(c[4]<=c[6]<=c[8] and (not j or c[4]>=obs['calls'][j-1][8]))
        for side,(task,start,items) in enumerate((left,right)):
            check(task==obs['tasks'][side] and task[1]==i+1 and task[2]=='worker'+str(side))
            mode.update(assigned=1,alive=1)
            if name=='skip':
                check(start is None and not items)
                mode.update(false_assigned=1,false_alive=1)
                continue
            calls = [r for r in obs['calls'] if r[0]==side]
            extra = int(name=='gap')
            check(len(items)==len(calls)+extra)
            raw = obs['seen'][side]
            check(task==raw[0] and raw[1]==items[0][0])
            check(task[4]<start<=raw[2]<=raw[3] and raw[2]<=items[0][1])
            clocks['upstream'].append(raw[3]-start)
            mode['executed'] += 1
            if extra:
                check(items[0][0]=='prior'+str(side))
            for idx,(token,begin,end,value) in enumerate(items,1):
                check(start<=begin<end and (idx==1 or items[idx-2][2]<=begin))
                expected = sum(((37*j+i)%1021)*(idx+j) for j in range(2048))
                check(value==expected)
                mode['computed'] += 1
                if idx<=extra:
                    continue
                _,t,pos,marks,received,answer,registered,num,closed = calls[idx-1-extra]
                check(token==t and pos==idx and num==expected and begin<=received and end<=closed)
                check(all(s[3]<=received for s in marks))
                bit,verified = answer
                check(type(verified) is bool and type(bit) is int and 0<bit<=63)
                intended = name=='both' or name=='first' and side==0 or name=='second' and side==1
                if idx==1+extra:
                    mode['first_registered_before_worker_end'] += registered<end
                    mode.update(expected_starts=intended,observed_starts=verified,
                                false_start=verified and not intended,missed_start=intended and not verified)
                    if intended:
                        check(len(marks)==1 and marks[0][:3]==raw[:3])
                        mode['mark_before_worker_begin'] += marks[0][3]<begin
                        mode['mark_before_receipt'] += marks[0][3]<received
                        mode['intended_registered_before_worker_end'] += registered<end
                        clocks['delivery'].append(marks[0][3]-start)
                        clocks['first_registered'].append(registered-start)
                        clocks['arrival'].append(received-start)
                        mode['on_time'] += int(verified and marks[0][3]-start<DUE)
                    if verified:
                        check(not extra and token==raw[1] and marks[0][3]>=raw[3])
                mode['inconsistent'] += verified!=intended
                mode['registration_before_worker_step_end'] += registered<end
                mode['calls'] += 1
                if int(token)>=4:
                    mode.update(suffix=1,correct=bit==1,excluded=not bit&1,
                                uncertain=bit!=1 and bool(bit&1))
    check(set(stats)==set(w.NAMES) and all(v['pairs']==10 for v in stats.values()))
    check(all(len(x)==10 for x in orders.values()) and digest(w.DEST)==pin)
    return dict(source=pin,conditions=stats,clocks_ns={k:describe(x) for k,x in clocks.items()})


if __name__=='__main__':
    check(len(sys.argv) in (2,3) and sys.argv[2:] in ([],['--write']))
    print(w.cap.t.verify_or_write(DEST,verify(sys.argv[1]),len(sys.argv)==3))
