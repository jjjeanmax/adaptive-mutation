"""Paired counterfactual stress on position-matched R06 records. No new training."""
from collections import Counter,defaultdict
from hashlib import sha256
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from cadence366c import cases, tracks, schedule, selected, require, ref
from score366c import labelled
from capture449 import fit_control, frames, MODES, notice

SCHEDULES = ("observed","swap","fast0","fast1","serial0","serial1","overlap","reverse")
VERSUS = {"reverse":"overlap","serial1":"serial0"}


def project(lines,flags,mode,seed,donor):
    if mode in SCHEDULES[:4]:
        order,_ = schedule(lines, "observed" if mode == "swap" else mode, seed)
    else:
        order = []
        for n in range(max(map(len,lines))):
            replies = []
            for j in ((1,0) if mode == "serial1" else (0,1)):
                if n >= len(lines[j]):
                    continue
                i,_,_,kind,code = lines[j][n]
                order.append((0,0,i,kind,code))
                target = order if mode.startswith("serial") else replies
                target.append((0,1,i,j,code))
            order.extend(reversed(replies) if mode == "reverse" else replies)
    events,ids = [],[]
    changed = {} if mode!="swap" else {
        r[0]:donor[k] for k,r in enumerate(lines[0])}
    for _,returned,i,value,code in order:
        kind,code,flag = changed.get(i,(value,code,flags[i]))
        if returned:
            events.append((None,code,value))
        else:
            events.append((kind,code,flag))
            ids.append(i)
    for line in lines:
        allowed = {r[0] for r in line}
        require([i for i in ids if i in allowed] == [r[0] for r in line])
    return events,ids


def scenarios():
    """Yield original row, tracks and projections. Only events go to the observer."""
    donors,records = {},{}
    for row in cases():
        lines,missing = tracks(row)
        live = ref.direct(row)
        flags = {i:notice(row,live[i]) for line in lines for i,*_ in line}
        if len(lines)==1:
            donors[row["run_id"]] = [(kind,code,flags[i]) for i,_,_,kind,code in lines[0]]
        else:
            records[row["run_id"]] = row,lines,flags,missing
    require(len(donors)==6 and len(records)==30 and set(donors).isdisjoint(records))
    require(sum(s[3] for s in records.values())==296)
    require(sum(sum(map(len,s[1])) for s in records.values())==25134)
    seeds = {key:i for i,key in enumerate(sorted(selected()))}
    for rank,key in enumerate(sorted(records)):
        row,lines,flags,_ = records[key]
        options = [d for d in sorted(donors) if len(donors[d])>=len(lines[0])]
        donor = donors[options[rank % len(options)]]
        streams = {m:project(lines,flags,m,seeds[key],donor) for m in SCHEDULES}
        require(streams["observed"][1] == streams["swap"][1])
        require(streams["overlap"][1] == streams["reverse"][1])
        yield row,lines,streams


def observer(model, events):
    feed = list(frames(events))
    clear = [pos==0 or events[pos-1][0] is None
             for pos,(op,_,_) in enumerate(events) if op is not None]
    model.prepare(feed)
    yield from model.issue(feed,clear)


def compare(table, modes, truth, answers, reference):
    for i,(side,q,tags) in truth.items():
        categories = ("all","q"+str(q),"scenario" if side else "routine")
        if "transition" in tags:
            categories += ("first","first_q"+str(q))
        bit = 1<<q
        for arm, p, r in zip(modes,answers[i],reference[i],strict=True):
            for bind,mask,old in (("bound",p[side],r[side]),("union",p[0]|p[1],r[0]|r[1])):
                require(0 < mask < 64 and 0 < old < 64)
                correct,excluded = mask==bit,not mask&bit
                for category in categories:
                    g = table[arm+"/"+bind+"/"+category]
                    g[0] += 1
                    g[1] += correct
                    g[2] += excluded
                    g[3] += mask!=old
                    g[4] += old==bit and not correct
                    g[5] += old!=bit and correct
                    g[6] += excluded and bool(old&bit)


def experiment(predict, modes):
    """predict(events) yields one tuple of lane pairs per issue in modes order."""
    outputs = []
    digest = sha256()
    changed = 0
    for row,lines,streams in scenarios():
        choices = {}
        for mode,(events,ids) in streams.items():
            raw = list(predict(events))
            choices[mode] = dict(zip(ids,raw,strict=True))
            require(len(choices[mode])==len(ids))
            digest.update(json.dumps(raw,separators=(",",":")).encode())
        base,cross = [streams[m][0] for m in ("observed","swap")]
        changes = sum(u!=v and u[0] is not None for u,v in zip(base,cross,strict=True))
        require(changes>0)
        changed += changes
        outputs.append((row,lines,choices))
    pin = digest.hexdigest()
    compact = selected()
    tables = {m:defaultdict(lambda:[0]*7) for m in SCHEDULES}
    for row,lines,choices in outputs:
        truth,_ = labelled(row,compact[row["run_id"]],lines)
        for mode,answers in choices.items():
            require(answers.keys()==truth.keys())
            compare(tables[mode],modes,truth,answers,choices[VERSUS.get(mode,"observed")])
    for m,t in tables.items():
        for key,(n,h,e,d,l,g,a) in t.items():
            baseline = tables[VERSUS.get(m,"observed")][key]
            require(n==baseline[0] and h==baseline[1]-l+g)
            require(n>=d>=l+g and n>=h+e and d>=a)
        for arm in modes:
            for bind in ("bound","union"):
                pref = arm+"/"+bind+"/"
                for group in ("first","all"):
                    section = pref+("first_q" if group=="first" else "q")
                    rows = [v for k,v in t.items() if k.startswith(section)]
                    require([sum(c) for c in zip(*rows,strict=True)] == t[pref+group])
                require(t[pref+"all"][0]==25134)
    return dict(columns=["n","h","e","changed","lost","gained","new_exclusions"],
                models=list(modes),versus=VERSUS,observations=pin,
                swapped=changed,cases=len(outputs),tables=tables)


if __name__=="__main__":
    require(sys.argv[1:] in (["--collect"],["--verify"]))
    model = fit_control()
    results = experiment(lambda events: observer(model,events), MODES)
    target = HERE/"swap449.json"
    if sys.argv[1:]==["--collect"]:
        with target.open("x",encoding="utf-8",newline="\n") as f:
            json.dump(results,f,sort_keys=True,indent=1)
            f.write("\n")
    require(results == json.loads(target.read_text(encoding="utf-8")))
    print(results["observations"],results["swapped"])
    for mode,t in results["tables"].items():
        print(mode,t["joint/bound/scenario"],t["joint/bound/first"])
