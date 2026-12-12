"""Reproduce the live corpus and a decoded, type-strict >350-tick continuous exercise."""
import gzip
import json
from pathlib import Path
import sys

from continuous import Consumer, stream, validate

HERE=Path(__file__).resolve().parent
PERIOD=stream.PERIOD_NS
T=350*PERIOD


def main():
    q=HERE.parent/"workflow_queue_v2/measured"
    model=stream.runtime.load_model(q/"wq2-model.json",stream.MODEL_SHA,q/"wq2-policy.json",stream.POLICY_SHA)
    with gzip.open(HERE/"measured/live.json.gz","rb") as f:
        raw=json.load(f)
    online={(r[1],r[2],r[3]):r for r in raw["external_events"]}
    checked=0
    for who in (0,1):
        collected={}
        def emit(mode,d):
            key=mode,d["tick_ns"]
            if key in collected:
                raise ValueError("duplicate output")
            collected[key]=d
        b=("strict-continuous",0,format(who+1,"032x"),raw["boot_sha256"],"CLOCK_MONOTONIC",who+1,1,0)
        epoch=raw["epochs"][who]
        consumer=Consumer(model,b,who,epoch,emit)
        times={(mode,slot):ns for mode,slot,ns,_ in raw["dispatches"][who]}
        for actor,slot,p,r in raw["receipts"]:
            if who!=actor:
                continue
            # The continuous adapter normally fans out synchronously. In the actual
            # instrument two per-arm dispatches have separately observed timestamps.
            # Replay those exact dispatches at the external model boundary; check the
            # single-ingress adapter independently immediately afterwards.
            ok=validate(p,slot,who,epoch,times["primary",slot],0)=="bound"
            for mode,data in (("primary",p),("dual",p if ok else r)):
                now=times[mode,slot]
                status=validate(data,slot,who,epoch,now,0)
                sample={"slot":slot,"lower_ns":data[0],"received_ns":data[1],"ok":status=="bound",
                        **dict(zip(("a","b","a_depth","b_depth"),data[5:] if status=="bound" else [None]*4))}
                consumer.engines[mode].receive(b,sample,now,consumer.writer(mode))
        consumer.advance(T)
        for (m,tick),d in collected.items():
            r=online[who,m,tick]
            assert tuple(d["point"].values())==tuple(r[5:7]) and (d["reason"],d["age_ns"])==tuple(r[7:9])
            assert all(p is v or (p is not None and v is not None and abs(p-v)<=1e-12)
                       for p,v in zip(d["measured_probability"].values(),r[9:11]))
            checked+=1
        # Also execute the continuous public API over every raw source slot, with
        # both arms using one primary ingress timestamp; account for boundary effects.
        collected.clear()
        consumer=Consumer(model,b,who,epoch,emit)
        for actor,slot,p,r in raw["receipts"]:
            if who!=actor:
                continue
            consumer.ingest("primary",slot,p,times["primary",slot])
            if consumer.awaiting==slot:
                consumer.ingest("reserve",slot,r,times["dual",slot])
        consumer.advance(T)
        for (m,tick),d in collected.items():
            r=online[who,m,tick]
            assert (d["point"]["A"],d["point"]["B"],d["reason"])==tuple(r[5:8])
        at=T+3_000_000
        forged=[at,at+1,0,False,epoch,1,0,1,0]
        assert validate(forged,13000,who,epoch,at+2,0)=="malformed"
        assert consumer.ingest("primary",13000,forged,at+2)["source"]=="malformed"
        assert consumer.ingest("reserve",13000,[at,at+2,0,who,"f"*20,3,0,3,0],at+3)["source"]=="wrong_epoch"
        assert consumer.ingest("reserve",13000,[at,at+4,0,who,epoch,3,0,3,0],at+5)=="unrequested_reserve"
        consumer.advance(360*PERIOD)
        for m in ("primary","dual"):
            assert len([k for k in collected if k[0]==m])==360
            assert collected[m,351*PERIOD]["reason"] is not None
            assert collected[m,360*PERIOD]["measured_probability"]=={"A":None,"B":None}
        at=360*PERIOD+1
        assert consumer.ingest("primary",13001,[at,at+1,0,who,epoch,3,3,3,3],at+2)["source"]=="bound"
        consumer.close(361*PERIOD)
        assert all(collected[m,361*PERIOD]["reason"] is None for m in ("primary","dual"))
    assert checked==1400
    print("Both arms reproduced 1400 actual online messages; strict ingress passed 361 ticks per session, including outage and recovery.")


if __name__=="__main__":
    main()
