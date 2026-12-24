"""Passive two-source phase estimate on the strictly observed receipt prefix."""
from math import isfinite
from phase_gaps import GapModel
from phase_monitor import STEP, FIRST, LAST, require
from phase_return_snapshot import validate_part

MS=1_000_000
KEEP=1200*MS
DELAY=10*MS
UNKNOWN=6
# Event symbol 0..3 GET, 4..7 POST, 8..9 auth, 10 flow, 11 other.
TYPES=12
SPANS=(50,100,200,500,1200)
SERVER_WIDTH=TYPES*(1+len(SPANS))+len(SPANS)*4
EXTRA_WIDTH=2*(4*5+5)
WIDTH=SERVER_WIDTH+EXTRA_WIDTH
NAMES=('server','paired','mix_server','mix','veto')


def category(status):
    require(type(status) is int and 100<=status<600)
    return 0 if 200<=status<300 else 1 if status in (401,403) else 2 if status==404 else 3


def encode(e):
    if e['source']=='http':
        c=category(e['status'])
        return c if e['method']=='GET' else c+4 if e['method']=='POST' else 11
    if e['source']=='auth':
        require(type(e['success']) is bool)
        return 8+int(not e['success'])
    require(e['source']=='flow')
    return 10


def service(rows,t):
    # Source times describe age only. No raw target, volume, name or clock origin.
    out=[-1]*TYPES
    for at,k in rows:
        out[k]=(t-at)//MS
    for span in SPANS:
        left=t-span*MS
        counts=[0]*TYPES
        groups=changes=short=0
        prev=None
        for at,k in rows:
            if at<left:
                continue
            counts[k]+=1
            if prev is None or at-prev[0]>20*MS:
                groups+=1
            else:
                changes+=int(k!=prev[1])
                short+=int(at-prev[0]<=3*MS)
            prev=(at,k)
        out.extend(counts)
        out.extend((sum(counts),groups,changes,short))
    return out


def lane(tail,rows,t):
    # Recent HTTP coincidences indicate possible support only. No actor attribution.
    prev=None
    detail=[]
    ok=denied=brief=regular=0
    for stamp,status in reversed(tail):
        if stamp<t-KEEP:
            break
        c=category(status)
        ok+=c==0
        denied+=c==1
        gap=-1 if prev is None else (prev-stamp)//MS
        brief+=0<=gap<20
        regular+=25<=gap<=200
        prev=stamp
        near=[kind for at,kind in rows if 0<=stamp-at<=10*MS and kind<8 and kind%4==c]
        detail.extend(((t-stamp)//MS,c,gap,near.count(c),near.count(c+4)))
    return (len(detail)//5,ok,denied,brief,regular,*detail,*([-1]*(20-len(detail))))


class Evidence:
    """One bounded service history and two stable client slots per verified scope."""
    def __init__(self):
        self.state={}

    def cut(self,ids,tick,batch,packet,final,available=True):
        require(type(tick) is int and FIRST<=tick<=LAST and type(final) is bool
                and type(available) is bool and isinstance(ids,tuple) and len(ids)==2
                and all(type(k) is str and k for k in ids))
        prior,history,parts,ok=self.state.get(ids,(FIRST-1,[],[None,None],True))
        require(prior+1==tick)
        t=tick*STEP
        bound=t-DELAY
        last=0 if tick==FIRST else (tick-1)/20
        rows=[a for a in history if a[0]>=t-KEEP]
        for e in batch:
            time,arr=e['occurred_s'],e['received_s']
            require(all(type(v) in (float,int) and isfinite(v) for v in (time,arr))
                    and 0<=time<=arr and last<=arr<tick/20)
            last=arr
            stamp=round(time*1e9)
            if stamp>=t-KEEP:
                rows.append((stamp,encode(e)))
        rows.sort()
        complete=False
        if ok and packet is not None:
            ok=(type(packet) is dict and set(packet)=={'until','parts'} and
                type(packet['until']) is int and packet['until']==bound and
                type(packet['parts']) is list and len(packet['parts'])==2)
            if ok:
                parts=parts.copy()
                complete=True
                for index,item in enumerate(packet['parts']):
                    if item is None:
                        complete=False
                        continue
                    v=validate_part(item,bound,parts[index])
                    if v is None:
                        ok=False
                        break
                    parts[index]=v
        if final:
            self.state.pop(ids,None)
        else:
            self.state[ids]=tick,rows if available else [],parts,ok
        if not (available and complete and ok and rows and rows[-1][0]>=t-200*MS):
            return None
        # The permutation of the two stable inputs cannot be a class feature.
        a,b=sorted(lane(part[1],rows,t) for part in parts)
        features=service(rows,t)+list(a+b)
        require(len(features)==WIDTH)
        return features


def combine(p,prior):
    if not p:
        return UNKNOWN,prior,prior
    top=max(range(6),key=p.__getitem__)
    gated=UNKNOWN if prior!=UNKNOWN and p[prior]<.1 else prior
    return (top if p[top]>=.8 else UNKNOWN,top if p[top]>=.9 else gated,gated)


class Joint:
    """Return all comparison codes. Fallback on missing clients is supplied by the caller."""
    def __init__(self,weights):
        self.features=Evidence()
        self.heads={k:GapModel(weights[k]) for k in ('server','paired')}
        require([h.columns for h in self.heads.values()]==[SERVER_WIDTH,WIDTH])

    def step(self,ids,tick,batch,packet,final,prior,status):
        require(type(prior) is int and prior in range(7)
                and status in ('observed','empty_window','recovering','missing_source'))
        if status!='observed':
            prior=UNKNOWN
        x=self.features.cut(ids,tick,batch,packet,final,status not in ('missing_source','recovering'))
        probs={k:head.score(x[:head.columns],'observed').probabilities
               if x and status=='observed' else () for k,head in self.heads.items()}
        a,b,_=combine(probs['server'],prior)
        c,d,e=combine(probs['paired'],prior)
        return dict(zip(NAMES,(a,c,b,d,e),strict=True)),probs
