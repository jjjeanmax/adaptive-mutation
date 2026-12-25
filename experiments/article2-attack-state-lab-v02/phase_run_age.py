"""Expiry by age of a repeated passive estimate. No new phase from elapsed time."""
from phase_boundary import DELAY, FIRST, LAST, Lane, MS, STEP, UNKNOWN, require

RULES=('age_only','quiet_only','combined','shorter','longer')
MAX_GAP=5


class Series:
    """Track only strict answers. Output of an extension never feeds its own age."""
    def __init__(self):
        self.last=UNKNOWN
        self.since=self.seen=0
        self.tick=FIRST-1

    def advance(self,tick,code):
        require(type(tick) is int and self.tick+1==tick<=LAST and
                type(code) is int and code in range(7))
        self.tick=tick
        if tick-self.seen>MAX_GAP:
            self.last=UNKNOWN
        if code!=UNKNOWN:
            if code!=self.last:
                self.since=tick
            self.last=code
            self.seen=tick
        return (tick-self.since)*STEP if self.last!=UNKNOWN else 0


def quiet(lanes,end):
    """Absence on its own cannot justify a return to the ordinary pattern."""
    for i,channel in enumerate(lanes):
        if not channel.groups:
            continue
        stamp=channel.groups[-1][1]
        other=lanes[1-i].groups
        if (end-stamp>=200*MS and other and other[-1][2]>=3 and
                end-other[-1][1]<150*MS and other[-1][1]>stamp):
            return True
    return False


class AgeMonitor:
    """One instance per verified scope. Source failure forfeits any singleton.

    Timing limits are assumptions measured on a separate development population.
    Expiry merely withdraws a singleton. Only a fresh consistent two-line snapshot
    can support q0 in an unresolved observation with a prior base q0.
    """
    def __init__(self,limits):
        require(type(limits) is tuple and len(limits)==6 and
                all(type(v) is int and v>=10*STEP for v in limits))
        self.limits=limits
        self.series=Series()
        self.valid=True
        self.lanes=Lane(),Lane()

    def step(self,tick,frame,strict,*,available,recent):
        require(type(available) is bool and type(recent) is bool)
        age=self.series.advance(tick,strict)
        end=tick*STEP-DELAY
        both=False
        if self.valid and frame is not None:
            try:
                require(type(frame) is dict and set(frame)=={'until','parts'}
                        and type(frame['until']) is int and frame['until']==end
                        and type(frame['parts']) is list and len(frame['parts'])==2)
                for lane,part in zip(self.lanes,frame['parts'],strict=True):
                    lane.advance(part,end)
                both=all(v is not None for v in frame['parts'])
            except (TypeError,KeyError,ValueError,OverflowError):
                self.valid=False
        if not self.valid or not available:
            self.series.last=UNKNOWN
            return (UNKNOWN,)*len(RULES)
        prior=self.series.last
        recover=(strict==UNKNOWN and prior==0 and recent and tick-self.series.seen<=3 and
                 both and quiet(self.lanes,end))
        ordinary=0 if recover else strict
        def expire(percent):
            return (UNKNOWN if strict in (1,3,4) and 100*age>=percent*self.limits[strict]
                    else ordinary)
        base=expire(100)
        return (strict if recover else base,ordinary,base,expire(75),expire(125))
