"""Online passive follow-up with no reference data or scorer."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live99
from refresh99 import Output, need_zero
from phase_replay.blind_windows import require, pack, parse


def follow(before, codes, onset):
    latest = codes[-1]
    active = set(codes)-{6}
    if 4 in active:
        return previous(before,codes,onset)
    if 3 in active:
        if len(active)>1:
            return 6
        if len(codes)==1:
            return None
        if len(codes)==2:
            return 3 if latest==onset==3 else None
        return 3 if codes[-2:]==[3,3] else 6
    if len(codes)==3 and latest==0 and active=={0} and onset==6 and set(before)<={0,6}:
        return 0
    return previous(before,codes,onset)


def previous(before,codes,onset):
    latest = codes[-1]
    active = set(codes)-{6}
    back = latest==0 and need_zero(before)
    if len(codes)==1:
        return latest if latest not in (4,6) and latest==onset and not back else None
    if len(active)>1 and (4 in active or len(codes)==3):
        return 6
    if len(codes)==2:
        if 4 in active or latest==6 or (back and (codes[0]!=0 or onset!=0)):
            return None
        return latest
    if 4 in active:
        return latest if codes[-2]==latest else 6
    if back and codes[-2]!=0:
        return 6
    return latest if latest==onset else 6


class Confirm:
    def __init__(self):
        self.active = {}

    def update(self, key, tick, current, onset, *, final=False, available=True):
        prior, history, seq = self.active.get(key,(3,[],[]))
        require(type(key)==tuple and len(key)==2 and all(type(k)==str and k.strip() for k in key))
        require(type(tick)==int and tick==prior+1 and type(final)==bool and type(available)==bool and
                all(type(c)==int and c in range(7) for c in (current,onset)))
        request = tick-len(seq) if seq or tick%4==0 else None
        choice = None
        reason = 'between_requests'
        if available:
            if request is not None:
                seq = seq+[current]
                choice = follow(history,seq,onset)
                if choice is None and final:
                    choice,reason = 6,'no_followup'
                elif choice is None:
                    reason = 'pending'
                elif choice==6:
                    reason = 'uncertain'
                else:
                    reason = 'immediate' if tick==request else 'refreshed'
            history = history[-3:]+[current]
        else:
            history = []
            choice = None if request is None else 6
            reason = 'missing_source'
        if final:
            self.active.pop(key,None)
        else:
            self.active[key] = tick,history,seq if choice is None else []
        return Output(request,choice,reason)


class Stream(live99.Stream):
    def __init__(self):
        super().__init__()
        self.policy = Confirm()


def serve(src,dest,ready=False):
    engine = Stream()
    if ready:
        dest.write(pack('ready'))
        dest.flush()
    for line in src:
        try:
            require(line.endswith(b'\n'))
            response = engine.update(parse(line))
        except (ValueError,TypeError,KeyError,OverflowError,RecursionError):
            response = dict(kind='invalid',decision=False,reason='invalid_record',
                            request_ns=None,deadline_ns=None,possible=list(live99.ALL))
        dest.write(pack(response))
        dest.flush()
    if engine.policy.active:
        raise ValueError('incomplete input block')


if __name__=='__main__':
    with live99.worker.threadpool_limits(limits=1):
        serve(sys.stdin.buffer,sys.stdout.buffer,sys.argv[1:]==['--worker'])
