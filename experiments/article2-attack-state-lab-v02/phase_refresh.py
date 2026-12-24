"""One causal reply per tick. New outputs cannot renew their own evidence."""
from dataclasses import dataclass
from math import isfinite

from phase_monitor import STEP, FIRST, LAST, require
from phase_return_snapshot import Snapshot, validate_part
from phase_dual import DELAY, UNKNOWN, Joint

NAMES=('same','fresh','recent','refresh','short')
WINDOW=5
MAX_AGE=24


@dataclass(frozen=True)
class Memory:
    tick: int = FIRST-1
    phase: int = UNKNOWN
    since: int = -MAX_AGE-1
    confirmed: int = -WINDOW-1
    last_three: int = -WINDOW-1


def arrived(tick,events,frame):
    """Only a new source occurrence can refresh a prior decision."""
    end=tick*STEP-DELAY
    require(type(frame) is dict and frame.keys()=={'until','parts'} and
            type(frame['until']) is int and frame['until']==end and
            type(frame['parts']) is list and len(frame['parts'])==2)
    recent=False
    for item in frame['parts']:
        if item is None:
            return False,False
        validated=validate_part(item,end)
        require(validated is not None)
        tail=validated[1]
        if tail and tail[-1][0]>=end-STEP:
            recent=True
    new=False
    prev=(tick-1)/20 if tick>FIRST else 0
    for e in events:
        start,receipt=e['occurred_s'],e['received_s']
        require(all(type(x) in (float,int) and isfinite(x) for x in (start,receipt))
                and 0<=start<=receipt and prev<=receipt<tick/20)
        prev=receipt
        new |= start>=(tick-1)/20
    return True,recent and new


class Refresh:
    """Input codes are from the verified concurrent base heads for this tick only."""
    def __init__(self):
        self.state={}

    def step(self,ids,tick,events,frame,renew,ten,observed,top,prob,mix,veto,final):
        require(type(ids) is tuple and len(ids)==2 and all(type(i) is str and i for i in ids)
                and type(tick) is int and FIRST<=tick<=LAST and type(observed) is bool
                and type(final) is bool and (tick<LAST or final)
                and all(type(q) is int and 0<=q<=UNKNOWN for q in (renew,ten,top,mix,veto))
                and type(prob) is int and veto in (UNKNOWN,ten))
        require((observed and top!=UNKNOWN and 0<=prob<=1_000_000) or
                (not observed and prob==-1 and top==renew==ten==veto==mix==UNKNOWN))
        prev=self.state.get(ids,Memory())
        require(prev.tick+1==tick)
        allow=observed and ten==UNKNOWN and mix!=UNKNOWN and mix==top and prob>500_000
        complete,fresh=arrived(tick,events,frame) if allow else (False,False)
        recent=fresh and prev.phase==mix and tick-prev.confirmed<=WINDOW
        safe=recent and (mix!=0 or tick-prev.last_three>WINDOW)
        age=tick-prev.since
        accept=(complete,fresh,recent,safe and age<=MAX_AGE,safe and age<=WINDOW)
        choices={k:mix if ok else veto for k,ok in zip(NAMES,accept,strict=True)}
        if final:
            self.state.pop(ids,None)
        else:
            # A gap drops continuity, but never makes an old series young again.
            label=prev.phase if ten==UNKNOWN else ten
            at=prev.since if label==prev.phase else tick
            mark=tick if ten!=UNKNOWN else prev.confirmed if observed else -WINDOW-1
            self.state[ids]=Memory(tick,label,at,mark,tick if 3 in (ten,renew) else prev.last_three)
        return choices


class PassiveRefresh:
    """Adapter for scoped events, the verified return frame and the causal service head.

    The caller supplies the current service head from the same observation prefix.
    Frames with contradictory history do not generate proposals in Joint.
    """
    def __init__(self,weights):
        self.client=Snapshot(DELAY)
        self.model=Joint(weights)
        self.rule=Refresh()

    def update(self,ids,tick,events,frame,renew,status,top,prob,final):
        ten=self.client.apply(ids,tick,frame,renew,status,final)
        codes,_=self.model.step(ids,tick,events,frame,final,ten,status)
        return self.rule.step(ids,tick,events,frame,renew,ten,status=='observed',top,
                              prob,codes['mix'],codes['veto'],final)['refresh']
