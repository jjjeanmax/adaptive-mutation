"""Finite independent checks. Run with python -I -B test_prefix343.py."""
import sys

# Bootstrap a sibling under isolated mode. The only tested import is prefix343.
sys.path.insert(0, __file__.replace('\\', '/').rsplit('/', 1)[0])
import prefix343 as p

SCOPE=(1,3,7,9,13,16,19)
SLOTS=(151,17)


def check(ok):
    if not ok:
        raise AssertionError('counterexample to prefix contract')


def perm(items):
    if not items:
        yield ()
    for i,x in enumerate(items):
        for tail in perm(items[:i]+items[i+1:]):
            yield (x,)+tail


def partitions(items):
    """Every ordered partition, no duplicates due to internal ordering."""
    if not items:
        yield ()
        return
    for choice in range(1,1<<len(items)):
        first=tuple(x for i,x in enumerate(items) if choice>>i&1)
        rest=tuple(x for x in items if x not in first)
        for tail in partitions(rest):
            yield (first,)+tail


def ready(accepted, needs):
    return {slot for slot,requires,limit in needs
            if sum(1 for x in accepted if requires>>x&1)>=limit}


def oracle(groups, needs):
    """Count first-ready slots by serial order. No residual-threshold formula."""
    accepted=set()
    possible=set()
    unique=()
    tied=False
    for group in groups:
        if not possible:
            for path in perm(group):
                copy=set(accepted)
                for bit in path:
                    copy.add(bit)
                    winners=ready(copy,needs)
                    if winners:
                        possible.update(winners)
                        tied |= len(winners)>1
                        break
            by_end=ready(accepted.union(group),needs)
            unique=tuple(by_end) if len(by_end)==1 else ()
            check(bool(by_end)==bool(possible))
        accepted.update(group)
        yield bool(possible), tuple(sorted(possible)), unique, tied


def bits(group):
    return sum(1<<x for x in group)


def one(groups,needs,expected):
    exact=coarse=p.Prefix(SCOPE,needs)
    seen=set()
    for pos,(group,(decided,slots,single,_)) in enumerate(zip(groups,expected,strict=True),1):
        mask=bits(group)
        exact=p.arrive(exact,SCOPE,pos,mask,True)
        coarse=p.arrive(coarse,SCOPE,pos,mask,True,unique_end=True)
        seen.update(group)
        for state,want in ((exact,slots),(coarse,single)):
            check(not state.broken and state.decided is decided and state.possible==want)
            check(state.used==bits(seen) and state.count==pos and
                  state.scope==SCOPE and state.needs==needs)


def exhaust():
    cases=prefixes=draws=ambiguous=advantage=0
    for n in range(1,5):
        support=[(m,k) for m in range(1,1<<n) for k in range(1,m.bit_count()+1)]
        for groups in partitions(tuple(range(n))):
            for a in support:
                for b in support:
                    needs=((SLOTS[0],*a),(SLOTS[1],*b))
                    expected=tuple(oracle(groups,needs))
                    one(groups,needs,expected)
                    _,w,u,tie=expected[-1]
                    cases+=1
                    prefixes+=len(groups)
                    draws+=tie
                    ambiguous+=len(w)>1
                    advantage+=len(w)==1 and not u
    check(cases==78721 and 0<draws<ambiguous<cases and advantage>0)
    return dict(configurations=cases,prefixes=prefixes,possible_tie=draws,
                ambiguous=ambiguous,unique_only_by_formula=advantage)


def rotated():
    # Relabel events and both consumer names, reverse input order. Exercise
    # all nonzero rotations, including sparse bit 62 and high slot numbers.
    cases=0
    for n in range(5,10):
        for width in range(1,5):
            groups=tuple(tuple(range(i,min(i+width,n))) for i in range(0,n,width))
            left=tuple(range(n-1))
            right=tuple(range(2,n))
            for x in range(1,len(left)+1):
                for y in range(1,len(right)+1):
                    needs=((151,bits(left),x),(17,bits(right),y))
                    expected=tuple(oracle(groups,needs))
                    for shift in range(1,n):
                        trans={k:(k+shift)%n for k in range(n)}
                        trans[n-shift]=62
                        renamed={151:1,17:(1<<63)-1}
                        seq=tuple(tuple(trans[q] for q in reversed(g)) for g in groups)
                        rn=((renamed[17],bits(trans[q] for q in right),y),
                            (renamed[151],bits(trans[q] for q in left),x))
                        want=tuple((d,tuple(sorted(renamed[i] for i in w)),
                                    tuple(renamed[i] for i in u),t)
                                   for d,w,u,t in expected)
                        one(seq,rn,want)
                        cases+=1
    return cases


def fail_closed():
    needs=((151,0b0001111,3),(17,0b0111011,3))
    states=[p.Prefix(SCOPE,needs)]
    for j,m in enumerate((4,3,8),1):
        states.append(p.arrive(states[-1],SCOPE,j,m,True))
    check(states[1].possible==() and states[2].possible==(151,)
          and states[3].possible==(151,))
    changes=[SCOPE[:i]+(v+1,)+SCOPE[i+1:] for i,v in enumerate(SCOPE)]
    tests=0
    for state in states:
        idx=state.count+1
        faults=[(SCOPE,idx,16,v) for v in (False,None,1,0)]
        faults.extend((SCOPE,j,16,True) for j in (idx+1,idx-1,True,-1,None))
        faults.extend((SCOPE,idx,m,True) for m in (None,True,0,-1,1<<63))
        faults.extend((rev,idx,16,True) for rev in changes)
        if state.used:
            faults.extend((SCOPE,idx,m,True) for m in (state.used,state.used|16))
        for args in faults:
            denied=p.arrive(state,*args)
            check(denied.broken and not denied.possible and not denied.decided)
            check(p.arrive(denied,SCOPE,idx,16,True).broken)
            tests+=1
    chosen=states[-1].possible
    for rev in changes:
        check(p.active(SCOPE,rev,chosen,1,1)==())
        tests+=1
    for now,want in ((9,()),(10,chosen),(250000010,chosen),(250000011,())):
        check(p.active(SCOPE,SCOPE,chosen,10,now)==want)
        tests+=1
    # An unreported partial batch is not detectable internally. A false external
    # guarantee changes the compatible set. This checks the contract's limit.
    first=p.Prefix(SCOPE,((151,1,1),(17,2,1)))
    check(p.arrive(first,SCOPE,1,3,True).possible==(17,151))
    check(p.arrive(first,SCOPE,1,1,False).broken)
    check(p.arrive(first,SCOPE,1,1,True).possible==(151,))
    return tests+3


if __name__=='__main__':
    result=exhaust()
    result['renamed']=rotated()
    result['fault_and_boundary_checks']=fail_closed()
    result['total_valid_configurations']=result['configurations']+result['renamed']
    print(result)
