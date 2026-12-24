"""Passive bounded observation stream. No assignment, transition plan or phase clock."""
from math import isfinite, exp
from statistics import median
from itertools import combinations

from phase_order import _code, _groups, _time
from phase_observations import observe, SYMBOLS
from state_estimator import StateDecision

CODES = tuple(sorted({_code(i,False) for i in range(len(SYMBOLS))}))
NAMES = {s:i for i,s in enumerate(CODES)}
WINDOWS = (.1,.2,.4,.8,1.6)
ALL = tuple(range(6))


def ms(t):
    return int(round(t*1000))


class Routine:
    """Two competing explanations of a fragment. Never impute a missing symbol."""
    def __init__(self,words):
        self.exact = set()
        self.partial = set()
        for seq in words:
            if not (4<=len(seq)<=16 and all(j in NAMES for j in seq)):
                raise ValueError('invalid background word')
            self.exact.add(tuple(seq))
            for k in range(1,1+len(seq)//4):
                self.partial.update(combinations(seq,len(seq)-k))
        self.partial.difference_update(self.exact)
        self.lengths = sorted({len(w) for w in self.exact|self.partial},reverse=True)

    def partition(self,group):
        codes = tuple(v for t,v in group)
        # Prefer exact evidence over a longer possible partial explanation.
        residual = []
        exact = partial = 0
        i = 0
        while i<len(codes):
            length = next((k for k in self.lengths if i+k<=len(codes) and
                           codes[i:i+k] in self.exact),0)
            if length:
                exact += length
            else:
                length = next((k for k in self.lengths if i+k<=len(codes) and
                               codes[i:i+k] in self.partial),0)
                if length:
                    partial += length
                else:
                    residual.append(group[i])
                    length = 1
            i += length
        return residual,exact,partial


def gaps(times,t):
    # Ages are relative to the observation cut. Long quiet periods carry no label.
    seq = [b-a for a,b in zip(times,times[1:]) if b-a>.02][-8:]
    age = min(2.,t-times[-1]) if times else 2.
    typical = median(seq) if seq else 0.
    return [len(times),ms(age),len(seq),ms(typical),ms(max(seq,default=0.)),
            round(min(age/typical,5.),2) if typical else -1.]


def composition(items,t):
    out = []
    for span in WINDOWS:
        hist = [0]*len(CODES)
        left = round(t-span,10)
        for stamp,j in reversed(items):
            if stamp<left:
                break
            hist[NAMES[j]] += 1
        n = sum(hist)
        out.extend([n,*hist,*(x/max(1,n) for x in hist)])
    return out


def project(h,t,lex):
    raw = [(a,b) for a,b,_ in h]
    groups = _groups(raw,.02)
    rest,ends,full,partial,tail = [],[],[],[],[]
    for g in groups:
        r,e,p = lex.partition(g)
        rest.extend(r)
        if r:
            ends.append(r[-1][0])
        if e:
            full.append(g[-1][0])
        if p:
            partial.append(g[-1][0])
        tail.append((g,r,e,p))
    x = composition(raw,t)+composition(rest,t)
    for stamps in ([g[-1][0] for g in groups],ends,full,partial):
        x.extend(gaps(stamps,t))
    # Keep the raw group as well as the residual. Partial matches can be spurious.
    for j in range(5):
        if j>=len(tail):
            x.extend([-1]*15)
            continue
        g,r,e,p = tail[-1-j]
        x.extend([ms(t-g[-1][0]),min(len(g),20),len(r),e,p])
        for row in (g,r):
            x.extend([NAMES[k] for a,k in row[:3]]+[-1]*max(0,3-len(row)))
            x.extend([NAMES[k] for a,k in row[-2:]]+[-1]*max(0,2-len(row)))
    for row in (raw,rest):
        for j in range(5):
            if j<len(row):
                a,k = row[-1-j]
                x.extend([ms(t-a),NAMES[k]])
            else:
                x.extend([-1,-1])
    lag = [ms(b-a) for a,k,b in h[-20:]]
    x.extend([lag[-1],median(lag),max(lag),min(lag),ms(t-max(b for a,k,b in h))])
    return x


class GapStream:
    """Late receipts update only the next cut. Maintain a distinct queue per verified key."""
    def __init__(self,words):
        self.lex = Routine(words)
        self.rows = {}

    def close(self,key):
        self.rows.pop(key,None)

    def cut(self,key,t,batch,sources):
        if not (type(key) is tuple and len(key)==2 and all(type(k) is str and k.strip() for k in key)):
            raise ValueError('missing scope')
        if not (type(sources) is dict and set(sources)=={'http','flow','auth'} and
                all(type(s) is bool for s in sources.values())):
            raise ValueError('missing health status')
        step,old,ready = self.rows.get(key,(0,[],0))
        tick = step+1 if step else 4
        if abs(_time(t)-tick*.05)>1e-10:
            raise ValueError('skipped cut or clock reset')
        t = tick*.05
        prev = step*.05
        new = []
        for e in batch:
            stamp,j = observe(e)
            if not prev<=stamp<t:
                raise ValueError('future, duplicated batch, or unordered receipt')
            new.append((e['occurred_s'],_code(j,False),stamp))
            prev = stamp
        if not all(sources.values()):
            self.rows[key] = tick,[],tick+16
            return None,'missing_source'
        left = round(t-2.,10)
        # Records originating before the last interruption do not restore history.
        if ready:
            left = max(left,(ready-16)*.05)
        h = sorted((v for v in old+new if v[0]>=left),key=lambda v:v[0])
        self.rows[key] = tick,h,ready
        if tick<ready:
            return None,'recovering'
        if not h or h[-1][0]<(tick-4)*.05:
            return None,'empty_window'
        return project(h,t,self.lex),'observed'


class GapModel:
    """Plain numeric export. Never unpickle an estimator on the receiving side."""
    def __init__(self,params):
        self.bias = params['base']
        self.trees = params['trees']
        self.temp = params['temperature']
        self.threshold = params['threshold']
        self.columns = params['columns']
        if not (len(self.bias)==6 and all(map(isfinite,self.bias)) and
                len(self.trees)==6*80 and .05<=self.temp<=20 and .5<=self.threshold<1):
            raise ValueError('model format')
        for tree in self.trees:
            if not tree:
                raise ValueError('empty tree')
            for i,(feature,split,left,right,value) in enumerate(tree):
                if not (isfinite(value) and isfinite(split) and ((feature==-1 and left==right==0) or
                        (0<=feature<self.columns and i<left<len(tree) and i<right<len(tree)))):
                    raise ValueError('malformed tree')

    def score(self,x,status):
        if status in ('missing_source','recovering','empty_window') and x is None:
            return StateDecision((),ALL,status)
        if status!='observed' or x is None or len(x)!=self.columns or not all(map(isfinite,x)):
            raise ValueError('invalid features')
        z = self.bias.copy()
        for j,tree in enumerate(self.trees):
            node = tree[0]
            while node[0]>=0:
                node = tree[node[2] if x[node[0]]<=node[1] else node[3]]
            z[j%6] += node[4]
        peak = max(z)
        unscaled = [exp((v-peak)/self.temp) for v in z]
        norm = sum(unscaled)
        p = tuple(v/norm for v in unscaled)
        q = z.index(peak)
        if p[q]>=self.threshold:
            return StateDecision(p,(q,),'supported')
        return StateDecision(p,ALL,'uncertain')
