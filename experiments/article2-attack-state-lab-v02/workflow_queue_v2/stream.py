"""W-Q2 stream/1: unbounded original ticks driven by the consumer's monotonic clock."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import queue
import sys
import threading
import time

if __package__:
    from . import runtime
else:
    import runtime


VERSION='W-Q2-stream/1'
PERIOD_NS=15_000_000
MODEL_SHA='193894e56edcd2655657655fb76cedd350b21422222cd80b25b961d5380818af'
POLICY_SHA='a196aeffb1fa0d7ecf46af108eaeda10dabe772327063bb64dc560cb1995aece'
MAX_LINE_BYTES=8192
MAX_INPUT_MESSAGES=128


def integer(value):
    return type(value) is int and value>=0


class Issuance:
    """A fixed-memory single-session stream; event and timer calls share one owner.

    Monotonic decision times are immutable. Receipt dispatch first issues every
    tick at or before arrival, even when the data describe an earlier instant.
    """
    def __init__(self,model,policy,binding):
        self.model,self.policy=model,policy
        self.binding=tuple(binding)
        self.next_tick=self.binding[-1]+PERIOD_NS
        self.now=self.binding[-1]
        self.history=runtime.CausalHistory()
        self.last_source_ns=None
        self.last_slot=None
        self.latest=None
        self.last_arrival=None
        self.active=True

    def matches(self,binding):
        return (self.active and type(binding) in (tuple,list) and len(binding)==len(self.binding)
                and all(type(a) is type(b) and a==b for a,b in zip(binding,self.binding)))

    def advance(self,now_ns,emit):
        """Emit one record per elapsed tick through a callback, with no backlog list."""
        runtime.require(self.active and integer(now_ns) and now_ns>=self.now,'clock regression or closed session')
        while self.next_tick<=now_ns:
            tick=self.next_tick
            age=None if self.latest is None else tick-self.latest['received_ns']
            if self.latest is None:
                reason='no_received_sample'
            elif self.latest['reason'] is not None:
                reason=self.latest['reason']
            elif age>runtime.MAX_AGE_NS:
                reason='stale_sample'
            else:
                reason=None
            features=self.history.at(tick)
            if reason:
                self.history.peak=[0,0]
            else:
                runtime.require(features is not None,'missing fresh queue history')
            prob={c:None if reason else runtime.positive_probability(features,self.model,c) for c in runtime.CODES}
            values=self.model['train_prevalence'] if reason else prob
            row={'type':'decision','stream_version':VERSION,'binding':self.binding,'tick_ns':tick,
                 'tick_id':f'g{self.binding[1]:03d}/{self.binding[2]}/{tick}',
                 'point':{c:int(values[c]>=self.policy['thresholds'][c]) for c in runtime.CODES},
                 'measured_probability':prob,'age_ns':age,'reason':reason,
                 'decision_basis':'train_prevalence' if reason else 'fresh_queue',
                 'assumed_prevalence':dict(values) if reason else None,
                 'history_peak':None if reason else {c:features[k] for c,k in zip(runtime.CODES,('a_peak','b_peak'))},
                 'consumer_arrival_ns':self.last_arrival}
            self.next_tick+=PERIOD_NS
            emit(row)
        self.now=now_ns

    def _mark_invalid(self,arrival,reason):
        # A bad current reading is evidence of a source failure, never an old
        # sample whose time can displace an already issued decision.
        self.history=runtime.CausalHistory()
        self.latest={'received_ns':arrival,'reason':reason}
        self.last_arrival=arrival

    def receive(self,binding,sample,arrival_ns,emit):
        self.advance(arrival_ns,emit)
        if not self.matches(binding):
            return 'rejected_foreign_binding'
        if not isinstance(sample,dict):
            self._mark_invalid(arrival_ns,'malformed_receipt')
            return 'reset_malformed_receipt'
        slot,t,lo=sample.get('slot'),sample.get('received_ns'),sample.get('lower_ns')
        if not (integer(slot) and integer(t) and integer(lo)
                and self.binding[-1]<=lo<=t<=arrival_ns and type(sample.get('ok')) is bool):
            self._mark_invalid(arrival_ns,'malformed_receipt')
            return 'reset_malformed_receipt'
        if ((self.last_source_ns is not None and (t<=self.last_source_ns or lo<self.last_source_ns))
                or (self.last_slot is not None and slot<=self.last_slot)):
            return 'rejected_nonmonotonic_receipt'
        keys=runtime.base.FIELDS
        healthy=sample['ok']
        good=(all(integer(sample.get(k)) for k in keys) and sample['a_depth']<=sample['a']
              and sample['b_depth']<=sample['b']) if healthy else all(k in sample and sample[k] is None for k in keys)
        if not good:
            self._mark_invalid(arrival_ns,'malformed_receipt')
            return 'reset_malformed_receipt'
        self.last_source_ns=t
        self.last_slot=slot
        self.last_arrival=arrival_ns
        if arrival_ns-t>runtime.MAX_AGE_NS:
            self._mark_invalid(arrival_ns,'stale_sample')
            self.latest['received_ns']=t
            return 'reset_stale_receipt'
        self.history.receive(sample)
        # All original ticks <= arrival were emitted before this point. Incorporate
        # this reading once, so a busy source never grows an inter-tick buffer.
        self.history.at(t+1)
        self.latest={'received_ns':t,'reason':None if healthy else 'queue_sample_failed'}
        return 'accepted' if healthy else 'reset_failed_receipt'

    def close(self,now_ns,emit):
        self.advance(now_ns,emit)
        self.active=False
        self.history=runtime.CausalHistory()
        self.latest=None


class Service:
    """Open and close independently bound streams. Retains only active bindings."""
    def __init__(self,model_path,policy_path):
        sealed=runtime.load_model(model_path,MODEL_SHA,policy_path,POLICY_SHA)
        self.model,self.policy=sealed.model,sealed.policy
        self.sessions={}
        self.workers={}

    def enroll(self,binding):
        # Use a short-lived frozen validator for one binding, with no retained
        # history of stopped sessions. Origin is part of every subsequent receipt.
        validated=runtime.base.Estimator(self.model,self.policy).enroll(binding,runtime.SCHEDULE)
        b=validated.binding
        key,worker=(b[0],b[2]),(b[3],b[5],b[6])
        runtime.require(key not in self.sessions and worker not in self.workers,'binding already active')
        s=Issuance(self.model,self.policy,b)
        self.sessions[key]=s
        self.workers[worker]=key
        return s

    def close(self,session,now_ns,emit):
        b=session.binding
        key,worker=(b[0],b[2]),(b[3],b[5],b[6])
        runtime.require(self.sessions.get(key) is session,'not an active stream')
        session.close(now_ns,emit)
        del self.sessions[key],self.workers[worker]


def read_lines(pipe,events):
    """Bound allocations even on untrusted, oversized or stalled input lines."""
    while True:
        line=pipe.readline(MAX_LINE_BYTES+1)
        if not line:
            return
        if len(line)>MAX_LINE_BYTES:
            while line and not line.endswith(b'\n'):
                line=pipe.readline(MAX_LINE_BYTES+1)
            events.put({'type':'invalid'})
            continue
        try:
            value=json.loads(line)
        except (ValueError,UnicodeError,RecursionError):
            value=None
        events.put(value if type(value) is dict else {'type':'invalid'})


def publish(row):
    if row['type']=='decision':
        row['issued_ns']=time.monotonic_ns()
    sys.stdout.write(json.dumps(row,separators=(',',':'),allow_nan=False)+'\n')
    sys.stdout.flush()


def run(args):
    service=Service(args.model,args.policy)
    if args.boot is None:
        path=Path('/proc/sys/kernel/random/boot_id')
        if not path.is_file():
            raise ValueError('supply the source boot identifier with --boot')
        args.boot=path.read_text().strip()
    start=time.monotonic_ns() if args.origin_ns is None else args.origin_ns
    binding=(args.run_id,args.group,args.sid,args.boot,'CLOCK_MONOTONIC',args.pid,args.pid_start,start)
    live=service.enroll(binding)
    events=queue.Queue(maxsize=MAX_INPUT_MESSAGES)
    # A daemon blocked in BufferedReader.readline holds its interpreter lock
    # during finalization. Use an independent unbuffered OS pipe handle so a
    # bound stop exits cleanly even while the parent keeps stdin open.
    import os
    control_pipe=os.fdopen(os.dup(sys.stdin.fileno()),'rb',buffering=0)
    threading.Thread(target=read_lines,args=(control_pipe,events),daemon=True).start()
    publish({'type':'ready','stream_version':VERSION,'binding':binding,'model_sha256':MODEL_SHA,
             'policy_sha256':POLICY_SHA,'stream_sha256':sha256(Path(__file__).read_bytes()).hexdigest(),
             'period_ns':PERIOD_NS,'max_age_ns':runtime.MAX_AGE_NS})
    while live.active:
        now=time.monotonic_ns()
        if now>=start:
            live.advance(now,publish)
        try:
            event=events.get(timeout=max(0,(live.next_tick-time.monotonic_ns())/1e9))
        except queue.Empty:
            continue
        now=time.monotonic_ns()
        if not live.matches(event.get('binding')):
            publish({'type':'receipt_status','status':'rejected_unbound_or_foreign_message'})
        elif event.get('type')=='stop':
            service.close(live,max(start,now),publish)
            publish({'type':'stopped','binding':binding})
        elif event.get('type')=='sample' and now>=start:
            status=live.receive(binding,event.get('sample'),now,publish)
            if status!='accepted':
                publish({'type':'receipt_status','status':status})
        else:
            publish({'type':'receipt_status','status':'rejected_unknown_or_preorigin_message'})


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    here=Path(__file__).resolve().parent
    parser.add_argument('--model',type=Path,default=here/'measured'/'wq2-model.json')
    parser.add_argument('--policy',type=Path,default=here/'measured'/'wq2-policy.json')
    parser.add_argument('--run-id',required=True)
    parser.add_argument('--group',type=int,required=True)
    parser.add_argument('--sid',required=True)
    parser.add_argument('--boot')
    parser.add_argument('--pid',type=int,required=True)
    parser.add_argument('--pid-start',type=int,required=True)
    parser.add_argument('--origin-ns',type=int)
    run(parser.parse_args())
