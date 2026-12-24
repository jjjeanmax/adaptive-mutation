"""One response per request, bounded by two additional observation ticks."""
from dataclasses import dataclass

STEP = 50_000_000
DUE = 250_000_000
ALL = tuple(range(6))
MASK = {'control':0, 'check4':1, 'extra':2, 'return0':4, 'check3':8,
        'extend':3, 'primary':7, 'both':15}


def need_zero(history):
    return any(q in (4,5) for q in history[-4:])


def select(mask, before, samples, onset):
    """Use the last 4 raw codes and the current request prefix only. None means wait."""
    q = samples[-1]
    monitored = (4 in samples and mask & 1) or (3 in samples and mask & 8)
    back = q==0 and mask & 4 and need_zero(before)
    if len(samples)==1:
        return q if q!=6 and q==onset and not monitored and not back else None
    if (monitored or len(samples)==3) and len(set(samples)-{6})>1:
        return 6
    if len(samples)==2 and q==6 and (monitored or mask & 2):
        return None
    if (monitored and q!=6 and q!=onset) or (back and samples[-2]!=0):
        return None if len(samples)==2 else 6
    return q


@dataclass(frozen=True)
class Output:
    request: int | None
    value: int | None
    reason: str


class Refresh:
    """Track only non-terminal streams. The caller prevents reuse of a closed key."""
    def __init__(self, mode='primary'):
        self.mask = MASK[mode]
        self.active = {}

    def update(self, key, tick, current, onset, *, final=False, available=True):
        if (type(key)!=tuple or len(key)!=2 or not all(type(v)==str and v.strip() for v in key)
                or type(tick)!=int or type(final)!=bool or type(available)!=bool
                or any(type(v)!=int or v not in range(7) for v in (current,onset))):
            raise ValueError('bad input')
        prev, history, seq = self.active.get(key,(3,(),()))
        if tick!=prev+1:
            raise ValueError('skipped or repeated tick')
        request = tick-len(seq) if seq or tick%4==0 else None
        if not available:
            choice, reason = (6 if request is not None else None), 'missing_source'
            seq, history = (), ()
        else:
            if request is None:
                choice, reason = None, 'between_requests'
            else:
                seq += (current,)
                choice = select(self.mask,history,seq,onset)
                if choice is None and final:
                    choice, reason = 6, 'no_followup'
                elif choice is None:
                    reason = 'pending'
                elif choice==6:
                    reason = 'uncertain'
                else:
                    reason = 'immediate' if len(seq)==1 else 'refreshed'
                if choice is not None:
                    seq = ()
            history = (*history[-3:],current)
        if final:
            self.active.pop(key,None)
        else:
            self.active[key] = (tick,history,seq)
        return Output(request,choice,reason)


def replay(log, mode):
    """Replay stored model outputs. Never compute with later samples before they arrive."""
    engine = Refresh(mode)
    key = ('archive','one')
    outcomes = []
    for i, row in enumerate(log):
        result = engine.update(key,4+i,row[3],row[4],final=i+1==len(log))
        if result.value is not None:
            if result.request!=4+len(outcomes)*4:
                raise ValueError('request order')
            outcomes.append((i,result.value))
    if len(outcomes)!=(len(log)+3)//4 or engine.active:
        raise ValueError('incomplete replay')
    return outcomes
