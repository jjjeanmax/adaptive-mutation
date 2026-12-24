"""Passive inference from event density and anonymous repeat visits within one scope."""
from collections import Counter
from phase_gaps import project, ms
from phase_order import _groups
from phase_transition import scores, snapshot, movement, chronology
from phase_support import SupportStream


def extension(h, tick, lex):
    """Only invoked for an empty 200 ms window. Never during a recovery."""
    if not any(a >= (tick-5)*.05 and b >= (tick-4)*.05 for a,_,b in h):
        return False
    return sum(tuple(j for _,j in group) in lex.exact
               for group in _groups([(a,j) for a,j,_ in h],.02)) >= 3


def repeat_features(history, t):
    """All resource features are invariant to local one-to-one relabeling."""
    if any(v is None for a,v in history):
        return None
    out = []
    for span in (.2,.5,1.,2.):
        rows = [(a,k) for a,k in history if a >= round(t-span,10)]
        n = len(rows)
        out.append(n)
        for level in (0,1):
            # Service and (service, object) are separate anonymous keys.
            seq = [k[level] for _,k in rows]
            counts = Counter(seq)
            repeated = [a for a,k in rows[:-1] if k[level] == seq[-1]]
            out.extend([len(counts)/max(1,n), max(counts.values(),default=0)/max(1,n),
                        sum(a != b for a,b in zip(seq,seq[1:]))/max(1,n-1),
                        len(repeated)/max(1,n-1),
                        ms(rows[-1][0]-repeated[-1]) if repeated else -1])
    return out


class DensityStream:
    """The frozen baseline is never fed extended rows. All memory has a scope."""
    def __init__(self,words,base,vocabulary):
        self.core = SupportStream(words,base,vocabulary)
        self.resources = {}

    def close(self,key):
        self.core.close(key)
        self.resources.pop(key,None)

    def cut(self,key,t,batch,sources):
        new = []
        for e in batch:
            if e['source'] == 'http':
                ref = e.get('local_ref')
                if ref is not None:
                    if type(ref) not in (list,tuple) or len(ref)!=2 or any(
                            type(v) is not int or v<0 for v in ref):
                        raise ValueError('invalid local reference')
                    ref = tuple(ref)
                new.append((e['occurred_s'],ref))
        status,_,x = self.core.cut(key,t,batch,sources)
        if status=='missing_source':
            self.resources.pop(key,None)
            return status,None,None,None
        raw = self.core.state.stream
        tick,h,ready = raw.rows[key]
        end = tick*.05
        left = max(round(end-2.,10),(ready-16)*.05)
        objects = sorted([a for a in self.resources.get(key,[])+new if a[0]>=left],
                         key=lambda item:item[0])
        self.resources[key] = objects
        extended = x is None
        if extended:
            if status!='empty_window' or not extension(h,tick,raw.lex):
                return status,None,None,None
            # This extra row never enters the baseline's score history.
            v = project(h,end,raw.lex)
            a,b = (snapshot(scores(self.core.state.base[m],v)) for m in ('control','robust'))
            z = a+b+[int(a[7]==b[7])]+v+movement((),(a,b))+chronology(h,end,raw.lex)
            x = z+self.core.support.project(h,raw.lex,end)
        row = x+[int(extended)]
        extra = repeat_features(objects,end)
        return status,None if extended else x,row,None if extra is None else row+extra


def predict(state,heads,key,t,batch,sources):
    status,x,y,z = state.cut(key,t,batch,sources)
    baseline = heads['support'].score(x,status)
    now = 'observed' if y is not None else status
    basic = heads['density'].score(y,now)
    other = basic if z is None else heads['recurrence'].score(z,now)
    return baseline,basic,other
