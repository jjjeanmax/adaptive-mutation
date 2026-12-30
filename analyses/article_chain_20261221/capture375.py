"""375. Derive a causal, aggregate-only replay from the IAM-UEBA v1 deposit.

Source citation and terms in PLAN375.md. No network identifiers, location or
command text are retained. The analyst never writes or prints raw rows.
"""
from collections import Counter, defaultdict
from datetime import datetime
import csv
from hashlib import md5, sha256
import io
from itertools import groupby
import json
from pathlib import Path
import sys
from urllib.request import urlopen


HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]/"experiments"/"article2-attack-state-lab-v02"
sys.path[:0]=[str(HERE),str(LAB)]
from phase_session_history375 import SessionHistory
from capture374 import check, digest, git


URL="https://zenodo.org/records/22871318/files/events.csv?download=1"
SIZE=227648807
EXPECTED=dict(system_jobs=1468953,provisioning_api=546290,login_portal=152971,
              service_api=15000,admin_console=1058)
SPLIT=int((datetime(2024,1,1)-datetime(1970,1,1)).total_seconds())
VIEWS=("full","no_end","loss")
CLOSE=("close_session","log_out")


def extract(raw):
    counts,sources,omitted=Counter(),Counter(),Counter()
    sessions=set()
    events=[]
    epoch=datetime(1970,1,1)
    stream=csv.reader(io.TextIOWrapper(io.BytesIO(raw),encoding="utf-8-sig",newline=""))
    header=next(stream)
    check(len(header)==17 and [header[j] for j in (1,2,3,4,5,6,8,11,13)]==
          "timestamp event_source actor session action action_target os_family browser_family is_mobile".split(),
          "data dictionary changed")
    for row in stream:
        check(len(row)==17,"incomplete row")
        _,ts,channel,user,sid,action,target,*_=row
        sources[channel]+=1
        counts[action]+=1
        if sid:
            sessions.add(sid)
        if not sid or not user or user=="system":
            omitted["no_session" if not sid else "no_user"]+=1
            if action in ("log_in","log_out","close_session","flag_session_mismatch",
                          "exceed_session_limit","exceed_failed_password_limit"):
                omitted["detail_"+action]+=1
            continue
        dt=datetime.fromisoformat(ts)
        check(dt.tzinfo is None and not dt.microsecond,"unexpected clock")
        stamp=int((dt-epoch).total_seconds())
        device=row[8],row[11],row[13]
        events.append((stamp,user,sid,action,bool(target),device,channel))
    check(sources==EXPECTED and sum(counts.values())==2184272 and len(counts)==34,"data coverage")
    events.sort(key=lambda e:e[0])
    return events,dict(total=sum(counts.values()),sources=sources,actions=counts,omitted=omitted,
                       sessions=len(sessions),used=len(events),actors=len({e[1] for e in events}))


def fetch():
    with urlopen(URL,timeout=140) as handle:
        raw=handle.read(SIZE+1)
    check(len(raw)==SIZE and md5(raw,usedforsecurity=False).hexdigest()=="c06ba9fedb7442c2d7bf755c0f0b501a",
          "wrong source")
    events,metadata=extract(raw)
    metadata["sha256"]=sha256(raw).hexdigest()
    return events,metadata


def predict(events):
    estimates=[]
    engines=[SessionHistory() for _ in VIEWS]
    for stamp,group in groupby(events,key=lambda e:e[0]):
        bucket=list(group)
        for _,user,_,action,_,device,_ in bucket:
            estimates.append(tuple(e.predict(stamp,user,device,action=="flag_session_mismatch")
                                   for e in engines))
        # The real IDs may be used for future times only. No event in this
        # bucket is used for any other prediction in the bucket.
        histories=[(user,key,act,other,d) for _,user,key,act,other,d,_ in bucket]
        engines[0].ingest(stamp,histories)
        engines[1].ingest(stamp,[x for x in histories if x[2] not in CLOSE])
        engines[2].ingest(stamp,[] if stamp%32<4 else histories)
    return estimates


def run():
    output=HERE/"results375.json"
    sealfile=HERE/"seal375.json"
    again=sys.argv[1:]==["--verify"]
    check(again or len(sys.argv)==1,"unknown flag")
    if not again:
        check(not output.exists() and not sealfile.exists(),"preserve original")
    records,meta=fetch()
    answers=predict(records)
    proof=dict(source=meta["sha256"],reference=digest(records),predictions=digest(answers),
               n=len(answers))
    if again:
        seal=json.loads(sealfile.read_text("utf8"))
        check(all(seal[k]==v for k,v in proof.items()),"replay differs")
    else:
        import subprocess
        import time
        seal=dict(program=git("rev-parse","HEAD").decode(),**proof)
        print(json.dumps(seal),flush=True)
        for _ in range(1800):
            if sealfile.exists():
                s=subprocess.run(["git","show","HEAD:./seal375.json"],cwd=HERE,capture_output=True)
                if s.returncode==0 and json.loads(s.stdout)==seal:
                    break
            time.sleep(1)
        else:
            raise TimeoutError("no matching commit")
    check(digest(records)==seal["reference"] and digest(answers)==seal["predictions"],"data changed")
    from score375 import score
    result=dict(metadata=meta,seal=seal,**score(records,answers))
    if again:
        check(json.loads(output.read_text("utf8"))==json.loads(json.dumps(result)),"scores differ")
    else:
        with output.open("x",encoding="utf8",newline="\n") as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write("\n")
    print(meta["total"],meta["used"],meta["sessions"],result["crossings"],flush=True)


if __name__=="__main__":
    run()
