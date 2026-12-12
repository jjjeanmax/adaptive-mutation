"""Unbounded dual-channel consumer for one locally enrolled source and session."""
from argparse import ArgumentParser
import os
from pathlib import Path
import queue
import re
import sys
import threading
import time

if __package__:
    from .selector import select, stream
else:
    from selector import select, stream

VERSION="W-Q2-dual-local-continuous/1"
EPOCH=re.compile("[a-f0-9]{20,64}")


def uint(value):
    return type(value) is int and value>=0


def validate(row,slot,actor,epoch,now,origin):
    if not uint(slot) or not isinstance(row,(list,tuple)) or len(row) not in (5,9):
        return "malformed"
    lo,received,errno,sid,declared=row[:5]
    if not (uint(lo) and uint(received) and origin<=lo<=received<=now and type(errno) is int):
        return "malformed"
    if errno!=0:
        return "transport_failed" if len(row)==5 and sid is None and declared is None else "malformed"
    if (len(row)!=9 or not uint(sid) or type(declared) is not str or not EPOCH.fullmatch(declared)
            or any(not uint(v) for v in row[5:]) or row[7]>row[5] or row[8]>row[6]):
        return "malformed"
    if sid!=actor:
        return "wrong_sid"
    if declared!=epoch:
        return "wrong_epoch"
    return "bound"


class Consumer:
    """Single timer owner. An open slot never accepts an earlier or unrequested backup."""
    def __init__(self,sealed,binding,actor,epoch,emit):
        if not uint(actor) or type(epoch) is not str or not EPOCH.fullmatch(epoch):
            raise ValueError("invalid physical source enrollment")
        # Validate generation and the original source domain using the frozen model.
        enrolled=stream.runtime.base.Estimator(sealed.model,sealed.policy).enroll(binding,stream.runtime.SCHEDULE)
        self.binding=enrolled.binding
        self.actor,self.epoch=actor,epoch
        self.engines={m:stream.Issuance(sealed.model,sealed.policy,self.binding) for m in ("primary","dual")}
        self.emit=emit
        self.last_slot=-1
        self.awaiting=None

    def writer(self,mode):
        return lambda row:self.emit(mode,row)

    def advance(self,now):
        for mode,state in self.engines.items():
            state.advance(now,self.writer(mode))

    def ingest(self,channel,slot,row,now):
        self.advance(now)
        if not uint(slot) or channel not in ("primary","reserve"):
            return "malformed_slot_or_channel"
        if channel=="primary":
            if slot<=self.last_slot:
                return "duplicate_or_old_slot"
            self.last_slot=slot
            self.awaiting=None
        elif self.awaiting!=slot:
            return "unrequested_reserve"
        status=validate(row,slot,self.actor,self.epoch,now,self.binding[-1])
        if status=="bound":
            _,values=select(row,(self.actor,self.epoch))
        else:
            values=dict.fromkeys(("a","b","a_depth","b_depth"))
        lo,t=(now,now) if status=="malformed" else row[:2]
        sample=dict(slot=slot,lower_ns=lo,received_ns=t,ok=status=="bound",**values)
        outcomes={}
        mode="primary" if channel=="primary" else "dual"
        outcomes[mode]=self.engines[mode].receive(self.binding,sample,now,self.writer(mode))
        if channel=="primary" and outcomes["primary"]=="accepted":
            outcomes["dual"]=self.engines["dual"].receive(self.binding,sample,now,self.writer("dual"))
        self.awaiting=slot if channel=="primary" and outcomes["primary"]!="accepted" else None
        return {"source":status,"admission":outcomes}

    def close(self,now):
        for mode,state in self.engines.items():
            state.close(now,self.writer(mode))


def main(args):
    root=Path(__file__).resolve().parents[1]
    q=root/"workflow_queue_v2/measured"
    model=stream.runtime.load_model(q/"wq2-model.json",stream.MODEL_SHA,q/"wq2-policy.json",stream.POLICY_SHA)
    boot=args.boot or Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    binding=(args.run_id,args.group,args.sid,boot,"CLOCK_MONOTONIC",args.pid,args.pid_start,time.monotonic_ns())
    consumer=Consumer(model,binding,args.source_sid,args.epoch,lambda mode,row:stream.publish({**row,"mode":mode}))
    events=queue.Queue(maxsize=stream.MAX_INPUT_MESSAGES)
    pipe=os.fdopen(os.dup(sys.stdin.fileno()),"rb",buffering=0)
    threading.Thread(target=stream.read_lines,args=(pipe,events),daemon=True).start()
    stream.publish({"type":"ready","version":VERSION,"binding":binding,"epoch":args.epoch,"source_sid":args.source_sid,
                    "model_sha256":stream.MODEL_SHA,"policy_sha256":stream.POLICY_SHA})
    while True:
        consumer.advance(time.monotonic_ns())
        deadline=min(state.next_tick for state in consumer.engines.values())
        try:
            event=events.get(timeout=max(0,(deadline-time.monotonic_ns())/1e9))
        except queue.Empty:
            continue
        now=time.monotonic_ns()
        if not consumer.engines["primary"].matches(event.get("binding")):
            stream.publish({"type":"receipt_status","status":"foreign_envelope"})
        elif event.get("type")=="stop":
            consumer.close(now)
            stream.publish({"type":"stopped","binding":binding})
            return
        elif event.get("type")=="sample":
            result=consumer.ingest(event.get("channel"),event.get("slot"),event.get("receipt"),now)
            if not isinstance(result,dict) or result["source"]!="bound" or "accepted" not in result["admission"].values():
                code=result if type(result) is str else str(result["source"] if result["source"]!="bound" else
                                                            next(iter(result["admission"].values())))
                stream.publish({"type":"receipt_status","status":code,"diagnostic":result,
                                "channel":event.get("channel"),"binding":binding})
        else:
            stream.publish({"type":"receipt_status","status":"malformed_message"})


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    for arg in ("run-id","sid","epoch"):
        p.add_argument("--"+arg,required=True)
    for arg in ("group","pid","pid-start","source-sid"):
        p.add_argument("--"+arg,required=True,type=int)
    p.add_argument("--boot")
    main(p.parse_args())
