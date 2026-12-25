"""A causal passive reliability check for a received phase. One instance per task."""
from phase_boundary import Lane, LINK, STEP, MS, DELAY, UNKNOWN, rate
from phase_dual import require, GapModel, FIRST, LAST, category, service, encode, KEEP
from math import isfinite

MODES = ('expiry','support','episode')
MISSING = (-1,)*25


def signature(line, end, delivered):
    """Describe the age of an observed pattern, never the age of a labelled state."""
    if not delivered or not line.groups or end-line.groups[-1][1]>250*MS:
        return MISSING
    groups = line.groups
    last = groups[-1]
    elapsed = end-last[1]
    run = line.run()
    n = len(run)
    # A new group may be incomplete. Compare its shape to earlier closed groups.
    closed = run[:-1] if elapsed<LINK else run
    pairs = [i for i,g in enumerate(closed) if g[2]==2]
    single = len(closed)-1-pairs[-1] if pairs else len(closed)
    # A burst of doublets may contain occasional singleton observations.
    start = len(closed)
    while start and (closed[start-1][2]==2 or
                     (start>1 and start<len(closed) and closed[start-2][2]==2
                      and closed[start][2]==2)):
        start-=1
    def age(seq):
        return min(5000,(end-seq[0][0])//MS) if seq else -1
    recent=run[-6:]
    normal=rate(run[-8:])
    return (last[2],category(last[3]),elapsed//MS,(last[1]-last[0])//MS,
            n,age(run),normal//MS,min(40,10*elapsed//normal) if normal else -1,
            len(closed),len(pairs),single,age(closed[-single:] if single else []),
            len(closed)-start,age(closed[start:]),
            sum(g[2]==2 for g in recent),sum(g[3] in (401,403) for g in recent),
            sum(g[2]==2 for g in run[-12:]),
            *([v for g in reversed(run[-4:]) for v in (g[2],category(g[3]))]+[-1]*8)[:8])


class Pattern:
    """The upper observation watermark belongs only to the delivered part."""
    def __init__(self):
        self.lines = Lane(),Lane()
        self.tick = FIRST-1
        self.valid = True
        self.events = []

    def step(self,tick,batch,frame):
        require(type(tick) is int and self.tick+1==tick<=LAST)
        self.tick=tick
        if not self.valid:
            return None
        try:
            t = tick*STEP
            end = t-DELAY
            begin = 0 if tick==FIRST else (tick-1)/20
            self.events = [e for e in self.events if e[0]>=t-KEEP]
            for event in batch:
                a,b = event['occurred_s'],event['received_s']
                require(all(type(x) in (int,float) and isfinite(x) for x in (a,b))
                        and 0<=a<=b and begin<=b<tick/20)
                begin=b
                if round(a*1e9)>=t-KEEP:
                    self.events.append((round(a*1e9),encode(event)))
            self.events.sort()
            if frame is None:
                return None
            require(type(frame) is dict and set(frame)=={'until','parts'}
                    and type(frame['until']) is int and frame['until']==end
                    and type(frame['parts']) is list and len(frame['parts'])==2)
            obs=[]
            for line,part in zip(self.lines,frame['parts'],strict=True):
                line.advance(part,end)
                obs.append(signature(line,end,part is not None))
            if not self.events or self.events[-1][0]<t-200*MS or all(v==MISSING for v in obs):
                return None
            a,b=sorted(obs)
            return service(self.events,t)+list(a+b)
        except (ValueError,TypeError,KeyError,OverflowError):
            self.valid=False
            return None


def resolve(strict, previous, probs):
    """Evidence may retire a singleton. Only a recent independent baseline can renew it."""
    require(type(strict) is int and strict in range(7) and len(previous)<=5
            and all(type(q) is int and q in range(7) for q in previous))
    if not probs:
        return (strict,)*3
    require(len(probs)==6 and all(0<=p<=1 for p in probs) and abs(sum(probs)-1)<1e-8)
    peak=max(range(6),key=probs.__getitem__)
    expire = UNKNOWN if strict in (1,4) and probs[strict]<.8 else strict
    prior=next((k for k in reversed(previous) if k!=UNKNOWN),UNKNOWN)
    fill = strict==UNKNOWN and peak==prior and probs[peak]>=.985
    support = peak if fill else strict
    return expire,support,peak if fill else expire


class Episode:
    """Integrity loss is terminal for this task, an unavailable frame gives no extra vote."""
    def __init__(self,model):
        self.model=model
        self.history=[]
        self.pattern=Pattern()

    def step(self,tick,batch,frame,strict):
        row=self.pattern.step(tick,batch,frame)
        if not self.pattern.valid:
            return (UNKNOWN,)*3
        p = self.model.score(row,'observed').probabilities if row is not None else ()
        result=resolve(strict,self.history,p)
        self.history=(self.history+[strict])[-5:]
        return result
