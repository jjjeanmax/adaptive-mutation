"""Post hoc finite-domain bounds for 479, same and other.

No measured timings, training data or online decisions. A single function
is used for both roles. Equal prior probabilities on six inputs, public
output labels, no side channels, fixed x for repeated requests. The observer
knows the probabilities and tries to name one binary target correctly.
"""
from collections import Counter, defaultdict
from fractions import Fraction as F
from itertools import permutations, product
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify479 import ROW_ID, STATUS, COL_ID, X, setup, resolutions, require

TARGETS=(ROW_ID,STATUS)
ZERO=(0,)*6
EXPECTED=[
    [(0,0)],
    [(1,1)],
    [(0,2),(2,0)],
    [(1,3),(3,1),(6,0)],
    [(0,6),(2,4),(4,2),(6,1)],
    [(2,6),(4,4),(6,1)],
    [(0,6),(4,2),(6,0)]]
BAYES=[
    [(3,4)],
    [(4,4)],
    [(3,4)],
    [(4,5),(5,4)],
    [(3,6),(4,5),(5,4)],
    [(4,6),(5,5),(6,4)],
    [(3,6),(5,4)]]


def frontier(values):
    return sorted((a,b) for a,b in values if not any(
        u<=a and v<=b and (u,v)!=(a,b) for u,v in values))


def counts(output):
    # Outcome -1 is visible. Posterior counts are unnormalised by 6.
    by=defaultdict(list)
    for i,y in enumerate(output):
        by[y].append(i)
    exact=[]
    guessed=[]
    for target in TARGETS:
        counts=[sum(target[i] for i in indices) for indices in by.values()]
        groups=list(map(len,by.values()))
        error=sum(min(a,n-a) for a,n in zip(counts,groups))
        guessed.append(6-error)
        exact.append(sum(n for a,n in zip(counts,groups) if a in (0,n)))
    return tuple(exact),tuple(guessed)


def enumerate_outputs(allowed,check=False):
    joint=Counter()
    for out in product(*(a+(-1,) for a in allowed)):
        k=6-out.count(-1)
        exact,best=counts(out)
        if check:
            require(exact==tuple(6-resolutions(ZERO,out,t).count(None) for t in TARGETS),out)
        # A success reveals the row OR the column, hence at least one
        # binary quantity exactly. A refusal still allows two guesses.
        require(sum(exact)>=k and 2*sum(best)>=12+k,out)
        joint[k,exact,best]+=1
    require(sum(joint.values())==729,'domain')
    return joint


def deterministic():
    z,f,allowed=setup(0,'same',0)
    require(z==ZERO and len(set(f))==6,'whole input available')
    ref=enumerate_outputs(allowed,True)
    orders=set()
    for seed in range(12):
        regs=[setup(seed,v,i) for v,i in product(('same','other'),(0,1))]
        require(all(a==regs[0] for a in regs),'registrations differ')
        z,f,allowed=regs[0]
        require(z==ZERO and len(set(f))==6 and enumerate_outputs(allowed)==ref,seed)
        codes=tuple(allowed[i][0] for i in (0,3))+tuple(allowed[i][1] for i in range(3))
        orders.add(tuple(sorted(codes).index(c) for c in codes))
    # All 5! orders, even those not realised by the 12 original seeds.
    # Permuting the distinct exports cannot change the feasible functions.
    for order in permutations(range(5)):
        allowed=tuple((order[r],order[2+c]) for r,c in zip(ROW_ID,COL_ID))
        require(enumerate_outputs(allowed)==ref,order)
    print('12 encodings,',len(orders),'observed code orders. All 120 orders verified.')
    print('accepted | exact recovery /6 | best guess /6 | exact with AT LEAST this many accepted /6')
    for k in range(7):
        exact=frontier({a for n,a,b in ref if n==k})
        best=frontier({b for n,a,b in ref if n==k})
        require(exact==EXPECTED[k] and best==BAYES[k],k)
        at_least=frontier({a for n,a,b in ref if n>=k})
        print(k,exact,best,at_least)
    require(max(k for k,a,b in ref if a==(0,0))==0,'zero exact')
    require(max(k for k,a,b in ref if b==(3,4))==2,'no guess improvement')
    # Serve column 1 only. Its two positions reveal status=0 exactly.
    require(counts((-1,3,-1,-1,3,-1))==((0,2),(3,4)),'visible refusal')
    print('Max accepted with zero exact: 0/6. With prior guess rates unchanged: 2/6.')


def inspect(dist):
    # dist[i] assigns weights to visible transcripts conditional on x=i.
    exact=[]
    guesses=[]
    for target in TARGETS:
        mass=defaultdict(lambda:[F(0),F(0)])
        for i,law in enumerate(dist):
            require(sum(law.values())==1,'distribution')
            for word,p in law.items():
                mass[word][target[i]]+=p/6
        exact.append(sum(max(m) for m in mass.values() if min(m)==0))
        guesses.append(sum(max(m) for m in mass.values()))
    return tuple(exact),tuple(guesses)


def randomised(a,b,n,sticky=False):
    # Probability of the row code is a for column 0 and b otherwise.
    # The other choice is the column code. All service writes are valid.
    dist=[]
    for i in X:
        r,c=ROW_ID[i],COL_ID[i]
        p=a if c==0 else b
        law={}
        for picks in product((0,1),repeat=1 if sticky else n):
            t=sum(picks)
            prob=p**t*(1-p)**(len(picks)-t)
            if prob:
                word=tuple(r if pick else 2+c for pick in picks)
                law[word*n if sticky else word]=prob
        dist.append(law)
    return inspect(dist)


def bounds():
    # For any random policy with all writes accepted, let p=P(row code).
    # Row correct >= (1+p)/2. Status correct >= max(2/3,1-p/2).
    # Conditional on any accepted code at least one target is certain.
    # Sum of guesses >= 3/2, max >= 3/4. Both bounds are attained:
    # for p<=2/3 the mass of either status in row releases must be equal.
    for j in range(25):
        p=F(j,24)
        a=min(F(1),3*p/2)
        b=(3*p-a)/2
        exact,guess=randomised(a,b,1)
        require(guess==((1+p)/2,max(F(2,3),1-p/2)),p)
        if 0<p<1:
            require(exact==(p,1-p),p)
    require(randomised(F(3,4),F(3,8),1)[1]==(F(3,4),F(3,4)),'minimax')
    print('Full service minimax correct guess: 3/4 for each target.')
    # Permitting refusal of probability 1-s leaves the more general
    # lower bounds exact_R+exact_S >= s and guess_R+guess_S >= 1+s/2.
    # Thus no gains above both priors (1/2,2/3) requires s<=1/3,
    # attained by serving column 1 only. Neither implies secrecy.
    print('strategy, draws, exact R/S, optimal guess R/S (uniform six inputs)')
    for name,a,b in [('uniform',F(1,2),F(1,2)),('minimax',F(3,4),F(3,8))]:
        one=randomised(a,b,1)
        for n in (1,2,4,8):
            exact,guess=randomised(a,b,n)
            all_col=((1-a)**n+2*(1-b)**n)/3
            all_row=(a**n+2*b**n)/3
            require(exact==(1-all_col,1-all_row),(name,n,'support'))
            require(guess==(1-all_col/2,1-min(a**n,2*b**n)/3),(name,n,'Bayes'))
            require(randomised(a,b,n,True)==one,(name,n,'fixed draw'))
            print(name,n,*(str(x) for x in exact+guess))
    print('Fixed draw reused for the same item: no increase beyond one draw.')


if __name__=='__main__':
    deterministic()
    bounds()
