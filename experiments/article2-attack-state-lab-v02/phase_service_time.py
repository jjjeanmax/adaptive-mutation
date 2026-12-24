"""Passive measurements made by the serving process before collector receipt."""
from math import isfinite, log2
from statistics import median

from phase_gaps import ms
from phase_observations import observe
from phase_order import _code, _groups
from phase_onset import PairStream

BASE_COLUMNS = 747
# Four horizons, raw and residual. Last two groups are summarized separately.
EXTRA = 4*2*7 + 2*2*7
WIDTH = BASE_COLUMNS + EXTRA


def band(duration):
    """Floor in microseconds on a log2 scale. Zero is a measured duration."""
    return min(30, int(log2(1 + 1000*duration)))


def summary(rows, end, scale):
    if not rows:
        return [0]+[-1]*6
    times = [d for _, d in rows]
    last = times[-1]
    normal = median(times[:-1]) if len(times)>1 else None
    rel = -1 if not normal else min(32.,round(last/normal,2))
    return [len(times),ms(end-rows[-1][0]),band(last*scale),band(median(times)*scale),
            band(max(times)*scale),band(min(times)*scale),rel]


def features(groups, end, scale=1.):
    if type(scale) not in (int,float) or not isfinite(scale) or not 0<scale<=100:
        raise ValueError('invalid duration scale')
    out = []
    for side in (0,1):
        seq = [group[side] for group in groups if group[side]]
        all_rows = [entry for group in seq for entry in group]
        for span in (.05,.2,.5,2.):
            left = round(end-span,10)
            out.extend(summary([r for r in all_rows if r[0]>=left],end,scale))
        for j in (1,2):
            out.extend(summary(seq[-j] if j<=len(seq) else [],end,scale))
    return out


def partition(history, lex):
    parts = []
    for group in _groups([(a,(j,d)) for a,j,d in history],.02):
        encoded = [(i,j) for i,(_, (j,d)) in enumerate(group)]
        rest = lex.partition(encoded)[0]
        use = {i for i,_ in rest}
        raw, residual = [], []
        for i,(stamp,(_,duration)) in enumerate(group):
            if duration is not None:
                raw.append((stamp,duration))
                if i in use:
                    residual.append((stamp,duration))
        parts.append((raw,residual))
    return parts


class ServiceStream:
    """A missing server measurement invalidates only the new feature block."""
    def __init__(self,words,base,vocabulary):
        self.pair = PairStream(words,base,vocabulary)
        self.times = {}

    def close(self,key):
        self.pair.close(key)
        self.times.pop(key,None)

    def cut(self,key,t,batch,sources):
        new = []
        for e in batch:
            _,code = observe(e)
            http = e['source']=='http'
            duration = e.get('service_ms') if http else None
            if duration is not None and (type(duration) not in (float,int)
                    or not isfinite(duration) or not 0<=duration<=86400000):
                raise ValueError('invalid server duration')
            new.append((e['occurred_s'],_code(code,False),duration,http))
        status,y,z,pair = self.pair.cut(key,t,batch,sources)
        if status=='missing_source':
            self.times.pop(key,None)
            return status,y,z,pair,None
        raw = self.pair.core.core.state.stream
        tick,h,ready = raw.rows[key]
        end = tick*.05
        left = max(round(end-2.,10),(ready-16)*.05)
        records = sorted((e for e in self.times.get(key,[])+new if e[0]>=left),key=lambda e:e[0])
        self.times[key] = records
        if z is None or any(is_http and d is None for a,j,d,is_http in records):
            return status,y,z,pair,None
        if len(z)!=BASE_COLUMNS or [(a,j) for a,j,_,_ in records]!=[(a,j) for a,j,_ in h]:
            raise ValueError('misaligned duration stream')
        return status,y,z,pair,partition([(a,j,d) for a,j,d,_ in records],raw.lex)


def classify(heads,status,y,z,parts,end,scale=1.):
    if z is None:
        return heads['density'].score(y,status)
    if parts is None:
        return heads['recurrence'].score(z,status)
    return heads['duration'].score(z+features(parts,end,scale),status)
