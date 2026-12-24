"""Passive per-task status on every tick, no archives, labels or outcome inputs."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure95 as frozen
from adaptive95 import Adaptive, ALL, STEP, DUE
from phase_replay.blind_windows import key, pack, parse, require, FIELDS
from phase_observations import observe


def validate(row):
    require(type(row) is dict and set(row)=={'session','task','tick','events','sources','final'})
    ids = key(row)
    tick,events,sources = row['tick'],row['events'],row['sources']
    require(type(tick) is int and 4<=tick<=40000000 and type(row['final']) is bool)
    require(type(events) is list and type(sources) is dict and set(sources)==set(FIELDS)
            and all(type(v) is bool for v in sources.values()))
    prev = 0 if tick==4 else (tick-1)/20
    for e in events:
        require(type(e) is dict and type(e.get('source')) is str and e['source'] in FIELDS)
        source = e['source']
        fields = FIELDS[source]|{'source','received_s','occurred_s'}
        require(sources[source] and (set(e)==fields or
                (source=='http' and set(e)==fields|{'local_ref'})))
        if source=='http':
            require(e['method'] in ('GET','POST','other'))
            if 'local_ref' in e:
                ref = e['local_ref']
                require(type(ref) is list and len(ref)==2 and all(type(x) is int and x>=0 for x in ref))
        stamp,_ = observe(e)
        require(prev<=stamp<tick/20)
        prev = stamp
    return ids


def aligned(events):
    """Translate a verified exact boundary to the frozen model's internal clock."""
    out = []
    for event in events:
        e = event.copy()
        for field in ('received_s','occurred_s'):
            t = e[field]
            i = round(t*20)
            if t==i/20:
                e[field] = i*.05
        out.append(e)
    return out


class Stream:
    """One block. The caller binds events to tasks and measures receipt independently."""
    def __init__(self):
        self.state,self.heads,self.models = frozen.load(frozen.PIN)
        self.policy = Adaptive()
        self.closed = set()
        self.active = set()

    def update(self,row):
        ids = validate(row)
        require(ids not in self.closed)
        tick,final = row['tick'],row['final']
        status,y,z,pair = self.state.cut(ids,tick*.05,aligned(row['events']),row['sources'])
        answer = self.heads['density'].score(y,status) if z is None else self.heads['recurrence'].score(z,status)
        interval,_ = self.models['onset'].score(pair)
        raw = frozen.code(answer.possible)
        previous = frozen.code(interval)
        cut = tick*STEP
        # The worker does not know the arrival time at the receiver. This
        # clock is only for scheduling. Never certify delivery here.
        d = self.policy.update(ids,cut,cut,raw,previous,available=all(row['sources'].values()),final=final)
        if final:
            self.state.close(ids)
            self.active.discard(ids)
            self.closed.add(ids)
        else:
            self.active.add(ids)
        return dict(session=ids[0],task=ids[1],tick=tick,request_ns=d.request_ns,
                    cut_ns=cut,deadline_ns=d.request_ns+DUE,reason=d.reason,source_status=status,
                    possible=list(d.possible),current=raw,interval=previous)


def at_receiver(response,received_ns):
    """Arrival on the task's clock. This test cannot establish phase stability."""
    require(type(received_ns) is int and received_ns>=response['cut_ns'])
    if received_ns>response['deadline_ns']:
        return dict(response,reason='overdue',possible=list(ALL),received_ns=received_ns)
    return dict(response,received_ns=received_ns)


def serve(src,dest):
    engine = Stream()
    for line in src:
        try:
            require(line.endswith(b'\n'))
            response = engine.update(parse(line))
        except (ValueError,TypeError,KeyError,OverflowError,RecursionError):
            # A rejected record is not an update and must be resubmitted.
            response = dict(reason='invalid_record', possible=list(ALL))
        dest.write(pack(response))
        dest.flush()
    if engine.active:
        raise ValueError('incomplete input block')


if __name__=='__main__':
    with frozen.threadpool_limits(limits=1):
        serve(sys.stdin.buffer,sys.stdout.buffer)
