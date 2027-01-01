"""Audit pre-opening evidence, separate attribution from task purpose (no fitting)."""
from collections import Counter
from hashlib import file_digest
import json
from pathlib import Path
import sys
import tarfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture445 import c,require
from cadence366c import tracks,ref
from capture449d import additional
from routine448 import cases
from score366c import labelled

PAST = (("G",200), ("O",401), ("O",401))


def inspect_producer(source):
    name,pin,_ = c.PINS[source]
    with c.safe(c.ROOT/name).open("rb") as f:
        require(file_digest(f,"sha256").hexdigest()==pin)
        f.seek(0)
        with tarfile.open(fileobj=f,mode="r|gz") as arc:
            codes = [arc.extractfile(m).read().decode("utf8") for m in arc
                     if m.isfile() and Path(m.name).name=="testbed.py"]
    code, = codes
    lines = code.splitlines()
    result = {}
    for key,tag in (("auth","w.emit('auth',success=valid)"),
                    ("flow","w.emit('flow',bytes="),
                    ("http","w.emit('http',target="),
                    ("client","w.clients.append(")):
        result[key] = [i for i,x in enumerate(lines,1) if tag in x]
    require(result["auth"]==[129,143] and result["http"]==[162])
    require(result["flow"]==[156,160] and len(result["client"])==1)
    return result


def support(history):
    """Known completions as (op, code, target). No time, actor, or class used."""
    if len(history)<3 or tuple(x[:2] for x in history[-3:])!=PAST:
        return None
    prior = history[:-3]
    last = max((i for i,x in enumerate(prior) if x[:2]==("O",200)),default=-1)
    recent = prior[last+1:]
    return dict(n=True,
                prior_open=last>=0,
                prior_read=any(x[0] in "CD" and x[1]==200 for x in prior),
                recent_denied=any(x[:2]==("C",401) for x in recent),
                recent_success=any(x[0] in "CD" and x[1]==200 for x in recent),
                recent_denied_same=(history[-1][2] is not None and
                     any(x==("C",401,history[-1][2]) for x in recent)))


def local():
    pairs = list((tag,a) for tag,_,a,_ in cases())
    pairs.extend((str(n),a) for n,a in additional())
    require(len(pairs)==288)
    totals = Counter()
    for tag,audit in pairs:
        history = []
        for lane,op,code,_ in audit:
            if lane:
                continue
            if op=="O":
                v = support(history)
                if v:
                    del v["recent_denied_same"]
                    totals.update(v)
            history.append((op,code,None))
    require(totals["n"]==96)
    return totals


def recurrence(history):
    """Two flags since the last successful open. Reset all, or add read denials."""
    observed = [k for k,(_,status,_,_) in enumerate(history) if status is not None]
    last = max((k for k in observed if history[k][:2]==("O",200)),default=-1)
    flagged = [x for x in history[last+1:] if x[:2]==("C",401)]
    return dict(n=1,once=bool(flagged),twice=len(flagged)>=2)


def replay():
    sources = {}
    for source in sorted(c.PINS):
        sources[source] = dict(producer=inspect_producer(source), events=Counter(),
                               pairs=Counter(), labelled=Counter(), flags={})
    for src,_,row,rec in c.inputs(False):
        a = sources[src]
        a["events"]["runs"]+=1
        ev = ref.direct(row)
        links = ref.compatibility(ev,row["clients"])
        exact = {round(x["time_s"]*1e9):x["time_s"] for x in row["clients"]}
        require(len(exact)==len(row["clients"]))
        lines,omitted = tracks(row)
        truth,_ = labelled(row,rec,lines)
        seq = row["events"]
        require(all(x["received_s"]<y["received_s"] for x,y in zip(seq,seq[1:])))
        for x in seq:
            key = x["source"]
            require(set(x)==ref.FIELDS[key])
            a["events"][key]+=1
        for x in row["clients"]:
            require(set(x)==ref.FIELDS["clients"])
            a["events"]["clients"]+=1

        # Work only on previously returned, attributed operations. The
        # assignment of the current event is an offline delivery assumption.
        gaps = [r["received_s"] for i,r in ev.items()
                if i not in truth and r["received_s"]<row["observation_end_s"]]
        require(len(gaps)==omitted)
        a["events"]["omitted"]+=omitted
        for side,line in enumerate(lines):
            past = []
            for i,_,end,op,code in line:
                if op=="O":
                    cut = past[-1][3] if past else -1
                    h = [x for x in past if x[4]<=cut]
                    values = support([x[:3] for x in h])
                    if values:
                        a["pairs"].update(values)
                        a["pairs"]["prior_unresolved"]+=len(h)!=len(past)
                        # Diagnostic only. Do not expose these HTTP outcomes
                        # or preceding authentication results to the predictor.
                        prev = seq[i-1]
                        a["pairs"]["adjacent_auth"]+=prev["source"]=="auth"
                        a["pairs"]["adjacent_agrees"]+=(
                            prev["source"]=="auth" and prev["success"]==(code==200))
                        a["pairs"]["after_last_return"]+=(
                            prev["source"]=="auth" and prev["received_s"]>cut)
                        a["pairs"]["same_endpoint"]+=(
                            ev[i]["target"]==h[-1][2]==h[-2][2])
                        a["pairs"]["gap"]+=any(h[-3][5]<g<ev[i]["received_s"] for g in gaps)
                    # Partially missing status is simulated only after binding.
                    # Test all eight offsets so no favorable alignment is chosen.
                    seq0 = [x[:4] for x in h]
                    arms = {"all":recurrence(seq0)}
                    for offset in range(8):
                        damaged = [(k,None if j%8==offset else status,t,r)
                                   for j,(k,status,t,r) in enumerate(seq0)]
                        arms[str(offset)] = recurrence(damaged)
                    lane,q,tags = truth[i]
                    require(side==lane and q in (0,2))
                    groups = ["q"+str(q)]
                    if "transition" in tags:
                        groups.append("first_q"+str(q))
                    if values:
                        groups.append("repeat_q"+str(q))
                        a["labelled"]["q"+str(q)]+=1
                    for arm,vals in arms.items():
                        cells = a["flags"].setdefault(arm,{})
                        for name in groups:
                            cells.setdefault(name,Counter()).update(vals)
                past.append((op,code,ev[i]["target"],exact[end],links[i][1],ev[i]["received_s"]))
    return sources


def audit():
    sources = replay()
    for src,n in (("r04",20),("r05",80),("r06",502)):
        require(sources[src]["pairs"]["n"]==n)
        require(sources[src]["labelled"]=={"q2":n})
    overall = {}
    for src in sources.values():
        for arm,cells in src["flags"].items():
            for key,vals in cells.items():
                target = overall.setdefault(arm,{}).setdefault(key,Counter())
                target.update(vals)
    require(sum(v["events"]["runs"] for v in sources.values())==276)
    require(sum(v["events"]["omitted"] for v in sources.values())==2320)
    require(overall["all"]["q0"]["n"]+overall["all"]["q2"]["n"]==49092)
    return dict(sources=sources,overall=overall,local=local(),
                schema={k:sorted(ref.FIELDS[k]) for k in ("http","clients","flow","auth")})


if __name__=="__main__":
    require(sys.argv[1:] in (["--collect"],["--verify"]))
    doc = audit()
    path = HERE/"source451.json"
    if sys.argv[1]=="--collect":
        with path.open("x", encoding="utf-8",newline="\n") as f:
            json.dump(doc,f,indent=1,sort_keys=True)
            f.write("\n")
    require(doc==json.loads(path.read_text(encoding="utf-8")))
    print(doc["local"],doc["overall"]["all"])
    for src,row in doc["sources"].items():
        print(src,row["pairs"])
