"""Read-only timing audit. Run python -I -B verify322t.py ROOT.
Uses sealed clocks and reference records only. No live collector or 322 scorer.
"""
from base64 import b64decode
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
from struct import Struct
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import verify321t as previous

SEAL = "de20ac770d83be73179e5fc9aa1b7e2e81bda3ff6faa077d97cffcd455060fef"
FORECAST = "f23d43806a5e584e40d7c07d1270a71b7989e499591bab307901f7639f37d5ac"
LIMIT = 250_000_000
FULL = (4,5,10,11)
MODES = tuple(previous.old.MODES)
LAYOUT = Struct("<11Q4B")


def require(ok,where):
    if not ok:
        raise ValueError(where)


def decode():
    blob = previous.read("records322.zb64",SEAL)
    header,raw = zlib.decompress(b64decode(blob.strip(),validate=True)).split(b"\n",1)
    meta = json.loads(header)
    require(meta["ns"]==1 and meta["corporate"] is meta["original_delivery"] is None,"scope")
    require(meta["pins"]["forecasts322.json"]==FORECAST,"forecast hash")
    for filename,pin in meta["pins"].items():
        previous.read(filename,pin)
    saved = json.loads(previous.read("forecasts322.json",FORECAST))
    require(meta["binary"]==saved["binary"],"binary")
    blocks = {}
    pos = 0
    for i,mode,n,pin in meta["index"]:
        require((i,mode) not in blocks,"repeated block")
        cols = memoryview(raw)[pos:pos+LAYOUT.size*n]
        pos += LAYOUT.size*n
        packed = bytes(x for row in zip(*(cols[k*n:(k+1)*n] for k in range(LAYOUT.size)),
                                        strict=True) for x in row)
        require(sha256(packed).hexdigest()==pin and len(packed)==n*LAYOUT.size,"records")
        length,sign,blob = saved["records"][f"{i}/{mode}"]
        masks = zlib.decompress(b64decode(blob,validate=True))
        require(len(masks)==length==2*n and sha256(masks).hexdigest()==sign,"predictions")
        rows = list(LAYOUT.iter_unpack(packed))
        require(bytes(r[11] for r in rows)==masks[::2],"timed predictions differ")
        for r in rows:
            require(min(r[:11])>0 and all(x<=y for x,y in zip(r[4:10],r[5:11])),"timing order")
            require(1<=r[11]<64 and r[12]==(r[11] if r[7]<LIMIT else 63) and max(r[13:])<=1,
                    "flags")
        blocks[i,mode] = rows
    require(len(MODES)==len(set(MODES))==49 and pos==len(raw) and
            set(blocks)=={(i,s) for i in FULL for s in MODES},"coverage")
    return blocks


def stamp(value):
    return Decimal(str(value))*1_000_000_000


def references(rec):
    stop = stamp(rec["observation_end_s"])
    direct = [e for e in rec["events"] if e["source"]=="http" and
              e["target"]!="peer" and stamp(e["received_s"])<stop]
    truth = [(z[3],z[4] if tag=="before" else z[3]) for z,tag in
             zip(previous.reference(rec),previous.order.ordering(rec),strict=True)]
    require(len(direct)==len(truth),"alignment")
    attempts = [e["method"]=="POST" and e["path"]=="/session" for e in direct]
    visible = [j for j,e in enumerate(direct) if not (attempts[j] and e["status"]==200)]
    clients = {c["actual_response_binding"]["request_id"]: c for c in rec["clients"]}
    require(len(clients)==len(rec["clients"]),"client duplicates")
    agent = []
    for j,e in enumerate(direct):
        c = clients[e["request_id"]]
        if c["actor"]=="agent":
            agent.append((j,stamp(e["received_s"]),stamp(c["time_s"])))
    states = [(stamp(x["time_s"]),x["state"]) for x in rec["truth"]]
    spans = []
    for k,(begin,q) in enumerate(states):
        if not k or begin>=stop:
            continue
        end = min(stop,states[k+1][0]) if k+1<len(states) else stop
        points = [(j,at,back) for j,at,back in agent if begin<at<end]
        require(all(truth[j][0]==q and at<=back for j,at,back in points),"transition alignment")
        spans.append((q,min(begin+LIMIT,end),points))
    return truth,attempts,visible,spans


def flags(row,q,cut,shared):
    issue,receipt,done,work,mask,applied = (row[i] for i in (5,6,8,9,11,12))
    target = 1<<q
    correct = mask==target
    ready = correct and applied==target and issue<receipt and done<LIMIT
    return dict(n=1,correct=correct,excluded=(mask&target)==0,used_excluded=(applied&target)==0,
                uncertain=not correct and bool(mask&target),correct_in_250=ready,
                strict=ready and done<min(cut,work),common=ready and done<min(shared,work))


def transition(q,deadline,points,rows,cuts,common):
    found = {"n"}
    for j,at,back in points:
        found.add("observed")
        if at>=deadline:
            continue
        found.add("inside")
        if at<back:
            found.add("window")
        test = flags(rows[j],q,cuts[j],common[j])
        if test["correct"]:
            found.add("correct_before_time")
        end = at+rows[j][8]
        if end>=deadline:
            continue
        for metric in ("correct_in_250","strict","common"):
            if test[metric]:
                found.add("clock_only" if metric=="correct_in_250" else metric)
                if end<back:
                    found.add(("clock" if metric=="correct_in_250" else metric)+"_return")
    return found


def run(root):
    blocks = decode()
    old = previous.decode()
    previous.order.provenance(root)
    records = {i:references(rec) for i,rec in enumerate(previous.m.source(root)) if i in FULL}
    lengths = {i:len(v[0]) for i,v in records.items()}
    require(sum(lengths.values())==2311 and sum(len(v[3]) for v in records.values())==53,"labels")
    historic = previous.deadlines(lengths)
    totals,groups,transitions = (defaultdict(Counter) for _ in range(3))
    control = Counter()
    for i,(truth,attempts,visible,spans) in records.items():
        cuts = {}
        starts = {p[0][0] for _,_,p in spans if p}
        for mode in MODES:
            r = blocks[i,mode]
            require(len(r)==len(truth),"length")
            older = dict(zip(visible,old[i,mode],strict=True))
            kind,_,offset = mode.partition("/")
            lost = list(previous.m.losses(len(truth),kind.removeprefix("both_"),i+int(offset or 0)))
            local = []
            for j,row in enumerate(r):
                require(row[13:]==(attempts[j],lost[j]),"attempt or missing flag")
                baseline = historic[i,mode][j]
                if j in older:
                    baseline = min(baseline,*older[j][:4])
                local.append(min(LIMIT,baseline,*row[:4]))
                control.update(dict(n=1,with_321=j in older,attempt=attempts[j],drop=lost[j],
                                    same_tick=row[5]==row[6],over250=row[8]>=LIMIT,
                                    exceeded_local=row[8]>=local[-1],after_work=row[8]>=row[9]))
            cuts[mode] = local
        shared = [min(values) for values in zip(*cuts.values(),strict=True)]
        for mode in MODES:
            rows = blocks[i,mode]
            for j,pair in enumerate(truth):
                for view,q in zip(("primary","ordered"),pair,strict=True):
                    x = flags(rows[j],q,cuts[mode][j],shared[j])
                    groups[view,mode,i,q].update(x)
                    totals[view].update(x)
                    if j in starts:
                        totals[view+"/first"].update(x)
            for q,end,points in spans:
                for kind,subset in (("first",points[:1]),("any",points)):
                    transitions[kind].update(transition(q,end,subset,rows,cuts[mode],shared))
    require(control["n"]==113239 and len(groups)==2352,"denominators")
    print("controls",dict(control))
    for view in ("primary","ordered"):
        require(totals[view]["n"]==113239,"view coverage")
        print(view,dict(totals[view]))
        print(view+"/first",dict(totals[view+"/first"]))
        for metric in ("correct","correct_in_250","strict","common"):
            modes,cells = 0,0
            for mode in MODES:
                count = 0
                for i in FULL:
                    bucket = [groups[view,mode,i,q] for q in range(6)]
                    if all(x["n"] and 5*x[metric]>=4*x["n"] and
                            20*max(x["excluded"],x["used_excluded"])<=x["n"] for x in bucket):
                        count += 1
                modes += count==4
                cells += count
            print(view,metric,"modes",modes,"cells",cells)
    for k in ("first","any"):
        require(transitions[k]["n"]==53*49,"transitions")
        print(k,dict(transitions[k]))


if __name__=="__main__":
    run(Path(sys.argv[1]))
