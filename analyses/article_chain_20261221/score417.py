"""Evaluate the frozen, in-memory assignments using the receiving application."""
from collections import Counter, defaultdict
from functools import lru_cache
from itertools import product
from statistics import median_low

from capture417 import (require, ARMS, ACTIVE, view, digest, ROUTES)
from phase_transfer417 import UNKNOWN

WINDOW = 250_000_000


@lru_cache(maxsize=16384)
def enumerate_accounts(b, first, final, direct):
    parts = b.initial + b.added + (b.target,)
    accounts = set()
    for xs in product(*[tuple(i for i in (1,2) if i&p.accounts) for p in parts]):
        if direct is not None and xs[-1]!=direct:
            continue
        rows = list(zip(parts,xs,strict=True))
        before = sum(p.size for p,x in rows[:len(b.initial)] if x==1)
        after = sum(p.size for p,x in rows if x==1 and p.item!=b.returned)
        if first in (None,before) and final in (None,after):
            accounts.add(xs[-1])
    require(accounts)
    return sum(accounts)


def identify(x, answer):
    a,b,c,d,e,f,g,h = x[:8]
    expected = [bytes([84,a,b]), bytes([67,int(c<=d)]), bytes([84,b,e]),
                bytes([73,2*a+f]), bytes([66,e,f,g,h])]
    matched = [j for j,y in enumerate(expected,1) if y.hex()==answer]
    require(matched)
    return tuple(matched)


def truth(book,data,label):
    original,q,worker,account,late,result = label
    complete,received,ledger,prior,order,repairs = result
    scope = book.scope
    require(prior==[(scope.old,scope.incumbent,sum(data[:4]))])
    left = [(j,w,r) for j,w,r in complete if j==scope.old]
    taken = [(j,w,r) for j,w,r in complete if j==scope.new]
    require(len(complete)==len(left)+len(taken))
    require(left==([(scope.old,worker,bytes([sum(data)]).hex())] if worker else []))
    initial = list(zip(book.initial+book.added,original,strict=True))
    start = sum(p.size for p,side in initial[:6] if side==1)
    expected = [(p.item,p.size,side) for p,side in initial if p.item!=book.returned]
    if account:
        expected.append((scope.new,book.target.size,account))
    require(sorted(expected)==ledger)
    final = sum(n for _,n,z in ledger if z==1)
    cost = sum(k for k in (1,2) if (scope.new,book.target.size,k) in ledger)
    require(account==cost and bool(taken)==bool(cost))
    if not taken:
        require(not received and not repairs and order==[(scope.new,book.requested,0)])
        return start,final,0,None,()
    (job,owner,answer), = taken
    require(owner==scope.incumbent and job==scope.new)
    mechanisms = identify(data,answer)
    require(q in mechanisms)
    require(received and all(i==job and v==answer and side in (1,2)
                             for i,side,v in received))
    destinations = [d for _,d,_ in received]
    paid = book.requested in destinations
    extra = (3-book.requested) in destinations
    require(order==[(job,book.requested,int(paid))])
    require(repairs==([(job,book.requested)] if late and cost!=book.requested else []))
    require(len(set(destinations))==len(destinations) and
            extra==((account!=book.requested)^late))
    return start,final,cost,(q if extra else 0),(mechanisms if extra else (0,))


def timing(t,control):
    begin,start,accept,deliver,read = t
    b0,s0,c0,_,r0 = control
    require(begin<=start<=accept<=deliver<=read and b0<=s0<=c0<=r0)
    local = accept<deliver<min(accept+WINDOW,read)
    from_accept = local and deliver-accept < r0-c0
    strict = from_accept and deliver-begin < min(WINDOW,r0-b0)
    return local,from_accept,strict,strict and deliver-start < r0-s0


def evaluate(rows,results):
    require(len(rows)==len(results)==1800)
    counts = defaultdict(lambda:defaultdict(Counter))
    starts = defaultdict(lambda:defaultdict(Counter))
    times = defaultdict(list)
    pairs = defaultdict(dict)
    for (b,shift,data,size,timings),label in zip(rows,results,strict=True):
        first,final,account,phase,possible = truth(b,data,label)
        _,q,worker,_,late,_ = label
        route = ROUTES[(0,b.scope.incumbent,b.scope.peer).index(worker)]
        launched = phase is not None
        control = timings['control'][0]
        require(set(timings)==set(ARMS))
        for arm,(t,p,seen,end) in timings.items():
            require(first==seen and end==final)
            if arm=='control':
                require(p is None)
                continue
            local,ready,strict,commit_time = timing(t,control)
            stamps = ('all',route,'new' if launched else 'none')
            for tag in stamps:
                starts[tag][arm].update(n=1,exact=p.continuation==worker and p.taken==launched,
                        wrong_a=p.continuation is not None and p.continuation!=worker,
                        wrong_b=p.taken is not None and p.taken!=launched,
                        unknown=p.taken is None, false_q0=not launched and p.possible==1)
                # Same parent completion in every condition. Compare two guesses.
                if arm=='early':
                    starts[tag]['retire'].update(n=1,exact=worker==0 and not launched,
                              wrong_a=worker!=0,wrong_b=launched,unknown=0,false_q0=0)
                    starts[tag]['default_start'].update(n=1,exact=worker==0 and launched,
                              wrong_a=worker!=0,wrong_b=not launched,unknown=0,false_q0=not launched)
            if arm in ('gap','stale'):
                require(p==UNKNOWN)
            else:
                require(p.continuation==worker and p.taken==launched)
            if not launched:
                require(p.possible==0 or p==UNKNOWN)
                continue
            basis = view(b,shift) if arm.startswith('partial') else b
            if arm not in ('gap','stale'):
                x = None if arm in ('last','partial_last','direct') else first
                y = None if arm in ('first','direct') else final
                z = account if arm in ('direct','both') else None
                require(enumerate_accounts(basis,x,y,z)==p.accounts)
            correct = p.accounts==account
            actual = 1<<phase
            valid = p.conditional==actual
            singleton = p.conditional.bit_count()==1
            consistent = sum(1<<j for j in possible)
            best = singleton and bool(consistent & p.conditional)
            certain = p.conditional==consistent and singleton
            if arm not in ('gap','stale'):
                require(p.possible==1|(1<<q))
            tags = ['all',size,route,'changed' if late else 'unchanged',
                    'q'+str(phase),'return_'+('same' if account==b.requested else 'other')]
            if basis!=b:
                tags.append('actually_hidden')
            for tag in tags:
                counts[tag][arm].update(n=1,account=correct,
                    wrong=not p.accounts&account,local=local and correct,
                    accepted=ready and correct,strict=strict and correct,
                    three_clocks=commit_time and correct,
                    exact=p.possible==actual,excluded=not p.possible&actual,
                    receiver_ambiguous=len(possible)>1,
                    receiver_min=certain,receiver_max=best,
                    receiver_strict_min=strict and certain,
                    receiver_strict_max=strict and best,
                    receiver_ex_min=not p.conditional&consistent,
                    receiver_ex_max=bool(consistent & ~p.conditional),
                    conditional=valid,conditional_excluded=not p.conditional&actual,
                    conditional_strict=strict and valid, possible_time=strict,
                    delivered=local, joint=strict and p.possible==actual)
            times[arm].append((t[3]-t[2],t[3]-t[0],control[4]-control[2],
                               control[4]-control[0],t[4]-t[3]))
            key = (b.scope,arm)
            pairs[key][account,late] = (p,correct,valid,phase,strict,first,final)
        require(timings['early'][1]==timings['late'][1])
    comparison = defaultdict(Counter)
    require(len(pairs)==360*len(ACTIVE))
    for (_,arm),entries in pairs.items():
        require(len(entries)==4)
        for i in (1,2):
            a,c,v,p,t,f,g = entries[i,False]
            d,e,z,h,u,r,s = entries[i,True]
            require(a==d and (f,g)==(r,s) and (p==0)!=(h==0))
            comparison[arm].update(identical=1, correct_both=v and z,
                  same_visible=a==d, same_account=c and e,
                  changed_direction=bool(v)!=bool(z))
        for late in (False,True):
            a,b = entries[1,late],entries[2,late]
            comparison[arm].update(paired=1,debits=a[1] and b[1],
                        debits_strict=a[1] and b[1] and a[4] and b[4],
                        purposes=a[2] and b[2],strict=a[2] and b[2] and a[4] and b[4])
    fields = ('accept_to_result','start_to_result','control_accept_to_read',
              'control_start_to_read','lead_over_own_read')
    latency = {arm:{k:median_low(v) for k,v in zip(fields,zip(*samples),strict=True)}
               for arm,samples in times.items()}
    return dict(groups=counts,starts=starts,pairs=comparison,median_ns=latency,
                observations=digest(rows),outcomes=digest(results),blocks=len(rows))
