"""449C. Isolate recipient history from all concurrent operations."""
from collections import defaultdict
from functools import lru_cache
import json
from pathlib import Path
import sys
from time import perf_counter_ns

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from swap449 import scenarios, SCHEDULES, selected, require
from capture445 import commit, load, seal_digest
from capture448c import fit_control
from capture442b import setup
from phase_local449 import Client, Direct, combine
from routine448 import cases

MODES = ("short","paired","aug","combined","lost_code","missed_route")


def runner():
    short = setup()[0]
    panel = fit_control()
    paired,aug = [Direct(m) for m in panel.models]
    cache = {}
    timings = []

    @lru_cache(None)
    def predict(history, op, key):
        past = tuple((k,c) for k,c,_ in history[-3:])
        v = short.answer(past,op,history[-1][2] if history else False)
        p,a = paired.answer(key),aug.answer(key)
        cache[key] = (p,a)
        return v,p,a,combine(v,p,a)

    def verify():
        panel.prepare([((k,None),) for k in cache])
        for k,r in cache.items():
            require(panel.table[k][:2] == r)

    def now(standard, degraded, op, count, timer):
        started = perf_counter_ns()
        key = standard.begin(op)
        if timer:
            live = aug.answer(key)
            timings.append(perf_counter_ns()-started)
        masks = predict(standard.history,op,key)
        if timer:
            require(live==masks[2])
        lost = predict(degraded.history,op,degraded.begin(op))[2]
        return (*masks,lost,63 if count%16 == 0 else masks[2])

    return now, verify, timings


def route(now, events, ids, lookup, timer):
    clients = [(Client(),Client()),(Client(),Client())]
    n = [0,0]
    pending = {}
    answer = {}
    calls = iter(ids)
    for op,code,flag in events:
        if op is not None:
            i = next(calls)
            lane = lookup[i]
            require(lane not in pending and i not in answer)
            n[lane] += 1
            answer[i] = now(*clients[lane],op,n[lane],timer)
            pending[lane] = flag
        else:
            lane = flag
            flag = pending.pop(lane)
            a,b = clients[lane]
            a.complete(code,flag)
            b.complete(code if n[lane]%8 else None,flag)
    require(not pending and next(calls,None) is None and len(answer)==len(ids))
    return answer


def capture():
    now, verify, times = runner()
    predictions, pins, ordinary = [],[],[]
    for row,lines,streams in scenarios():
        lookup = {i:j for j,line in enumerate(lines) for i,*_ in line}
        answers = {}
        for name,(events,ids) in streams.items():
            out = route(now,events,ids,lookup,name=="observed")
            answers[name] = out
            pins.append(seal_digest([[i,*out[i]] for i in sorted(out)]))
            for i,val in out.items():
                if name!="swap" or lookup[i]:
                    require(val==answers["observed"][i])
        predictions.append((row,lines,answers))
    for tag,mode,audit,_ in cases():
        clients = [(Client(),Client()),(Client(),Client())]
        n = [0,0]
        out = []
        for lane,op,code,_ in audit:
            n[lane] += 1
            a,b = clients[lane]
            out.append(now(a,b,op,n[lane],False))
            a.complete(code,False)
            b.complete(code if n[lane]%8 else None,False)
        ordinary.append((tag,audit,out))
        pins.append(seal_digest([tag,mode,out]))
    verify()
    require(len(times)==25134 and len(pins)==456)
    times.sort()
    measures = dict(n=len(times),median=times[len(times)//2],p95=times[(95*len(times)-1)//100],
                    maximum=times[-1],over_250ms=sum(t > 250000000 for t in times))
    return predictions,ordinary,pins,measures


def table():
    return defaultdict(lambda:defaultdict(lambda:[0,0,0]))


def add(cells, groups, masks, q):
    for method,mask in zip(MODES,masks,strict=True):
        require(0<mask<64)
        for group in groups:
            row = cells[method][group]
            row[0] += 1
            row[1] += mask == 1<<q
            row[2] += not mask & (1<<q)


def score(predictions, ordinary):
    from score366c import labelled
    labels = selected()
    # Six reschedulings were already checked for equality at every position.
    tables = {"observed":table(),"swap":table()}
    matched = table()
    for row,lines,answers in predictions:
        truth,pairs = labelled(row,labels[row["run_id"]],lines)
        for name,cells in tables.items():
            out = answers[name]
            require(out.keys()==truth.keys())
            for i,(side,q,tags) in truth.items():
                groups = ["all","q"+str(q),"scenario" if side else "routine"]
                if "transition" in tags:
                    groups.extend(["first","first_q"+str(q)])
                add(cells,groups,out[i],q)
        out = answers["observed"]
        for i,j in pairs:
            q = truth[j][1]
            require(truth[i][1]==0 and q>0)
            for m,u,v in zip(MODES,out[i],out[j],strict=True):
                for group in ("all","q"+str(q)):
                    r = matched[m][group]
                    r[0] += 1
                    r[1] += u==1 and v==1<<q
                    r[2] += not (u&1 and v&(1<<q))
    rout = defaultdict(table)
    for tag,audit,answers in ordinary:
        for (lane,op,status,k),masks in zip(audit,answers,strict=True):
            groups = ["other"] if lane else ["changed"]
            if not lane and op in "DC":
                groups.append("read")
            if not lane and op=="O" and not k and status==200:
                groups.append("first_open")
            add(rout[tag],groups,masks,0)
    for m in MODES:
        obs = tables["observed"][m]
        require(obs["scenario"]==tables["swap"][m]["scenario"])
        require(obs["first"][0]==425 and obs["all"][0]==25134)
        for group in ("","first_"):
            rows = [obs[group+"q"+str(q)] for q in range(6)]
            require(list(map(sum,zip(*rows,strict=True)))==obs["first" if group else "all"])
    return dict(columns=["n","h","e"],tables=tables,ordinary=rout,matched=matched)


if __name__=="__main__":
    require(sys.argv[1:] in (["--collect"],["--verify"]))
    preds, ordinary, pins, clock = capture()
    info = dict(methods=list(MODES), schedules=list(SCHEDULES))
    if sys.argv[1]=="--collect":
        require(not (HERE/"results449c.json").exists())
        seal = commit(pins,dict(**info,lookup_ns=clock),"seal449c.json")
    else:
        seal = load("seal449c.json")
    require(seal["observations"]==seal_digest(pins) and seal["blocks"]==len(pins)
            and all(seal[k]==v for k,v in info.items()))
    doc = dict(seal=seal,**score(preds,ordinary))
    if sys.argv[1]=="--collect":
        with (HERE/"results449c.json").open("x",encoding="utf-8",newline="\n") as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write("\n")
    require(doc==load("results449c.json"))
    print(clock)
    for m,t in doc["tables"]["observed"].items():
        print(m,t["first"],t["all"],doc["matched"][m]["all"])
