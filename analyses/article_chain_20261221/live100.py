"""Passive experiment with sequential, task-local entry decisions."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live99
from live99 import STEP, DUE, ALL, require, key, pack, parse, worker
from phase_entry import Entry


class Stream(live99.Stream):
    def __init__(self):
        super().__init__()
        self.policy = Entry()


class Receiver:
    """Check independent receipt against the request clock and the lifecycle of the task."""
    def __init__(self):
        self.last = {}

    def update(self, response, received_ns):
        ids = key(response)
        tick,req,cut = response['tick'],response['request_ns'],response['cut_ns']
        deadline,final,kind = response['deadline_ns'],response['final'],response['kind']
        reason,possible,source = response['reason'],response['possible'],response['source_status']
        require(type(tick)==int and 4<=tick<=40000000 and type(cut)==int and
                cut==tick*STEP and type(received_ns)==int and received_ns>=cut and
                type(final)==bool and response['decision'] is (kind=='decision') and
                type(possible)==list and all(type(q)==int and q in ALL for q in possible))
        require(all(type(response[k])==int and 0<=response[k]<=6 for k in ('current','interval')))
        require(source in ('observed','empty_window','missing_source','recovering') and
                (reason=='missing_source')==(source=='missing_source'))
        if kind=='status':
            require(tick%4!=0 and req is None and deadline is None and
                    reason in ('between_requests','missing_source') and possible==list(ALL))
        else:
            require(type(req)==int and req==tick//4*4*STEP and type(deadline)==int and deadline==req+DUE)
            if kind=='pending':
                require(not final and tick%4<2 and reason=='pending' and possible==list(ALL))
            else:
                require(kind=='decision' and tick%4<=2)
                if reason in ('immediate','refreshed'):
                    require(source=='observed' and possible==[response['current']] and
                            (reason=='immediate')==(req==cut))
                    if req==cut:
                        require(response['current']==response['interval']!=6)
                else:
                    require(possible==list(ALL) and (reason=='missing_source' or
                            reason=='no_followup' and final or reason=='uncertain' and req<cut))
        last,closed,floor = self.last.get(ids,(0,False,0))
        require(received_ns>=last)
        result = dict(response,received_ns=received_ns)
        if closed or cut<floor:
            result.update(kind='status',decision=False,request_ns=None,deadline_ns=None,
                          reason='superseded',possible=list(ALL))
        else:
            if kind!='status' or source in ('missing_source','recovering'):
                floor = cut+STEP
            if kind=='decision' and (final or received_ns>deadline):
                result.update(reason='observation_ended' if final else 'overdue',possible=list(ALL))
        self.last[ids] = received_ns,closed or final,floor
        return result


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
                            request_ns=None,deadline_ns=None,possible=list(ALL))
        dest.write(pack(response))
        dest.flush()
    if engine.policy.active:
        raise ValueError('incomplete input block')


if __name__=='__main__':
    with worker.threadpool_limits(limits=1):
        serve(sys.stdin.buffer,sys.stdout.buffer,sys.argv[1:]==['--worker'])
