"""449. Passive in-memory publication refresh with an optional final generation check."""
from collections import Counter, defaultdict
from contextlib import closing
from itertools import product
from pathlib import Path
from random import Random
import json
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from revision449 import (check, setup, install, snapshot, Object, Binding, Finding,
                         assess, replace, now, LIMIT, sample, outcome, sha256, ids_for_run)


N, SEED = 32, 449219
TARGET = HERE / "pre449.json"
ARMS = ("control", "once", "refresh", "confirm", "repair")
LINKS = ("full", "drop", "lost")
SCENES = {"stable":("AA","AA"), "same_number":("AC","AC"), "late":("AA","AC"),
          "restored":("AC","AA"), "order":("AA","CA"), "renewed":("AA","BB")}


def fingerprints():
    paths = (HERE / "PLANPRE449.md", HERE / "pre449.py")
    return {**ids_for_run(), **{p.name:sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
                               for p in paths}}


def stamp(db):
    return db.execute("select epoch,id from orders").fetchone() + db.execute(
        "select id from catalog").fetchone()


def calculate(db, link):
    win = stamp(db)
    evidence = snapshot(db, link)
    return win, assess(*evidence)


def run(db, sink, objects, values, key, scene, link, mode):
    initial, final = SCENES[scene]
    changed = initial!=final
    for table in ("result", "journal"):
        sink.execute("delete from "+table)
    # This process serializes committed publications and their subscribers.
    start = now()
    install(db, objects, key, initial)
    published = now()
    if mode!="control":
        tag, early = calculate(db, link)
        first = now()
        ready = first
    delivered = now()
    last_event = published
    if changed:
        edit = now()
        if initial[0]!=final[0]:
            key = replace(key,epoch=key.epoch+1)
        if initial[1]!=final[1] and initial[0]!=final[0]:
            db.execute("begin immediate")
            install(db,objects,key,final)
            db.execute("commit")
        elif initial[0]!=final[0]:
            obj=objects[final[0]]
            db.execute("update orders set epoch=?, version=?, id=?",
                       (key.epoch,obj.public_number,obj.publication))
        else:
            obj=objects[final[1]]
            db.execute("update catalog set version=?, id=?",(obj.public_number,obj.publication))
        last_event = now()
        if mode in ("refresh","confirm","repair") and link!="drop":
            tag, early = calculate(db,link)
            ready = now()
        released = now()
    request = now()
    db.execute("begin immediate")
    if mode in ("confirm","repair"):
        current = stamp(db)
        if current == tag:
            checked = early
        elif mode=="repair":
            replacement, checked = calculate(db,link)
            check(current==replacement)
        else:
            checked = Finding.INDETERMINATE
        confirmed = now()
    read = now()
    payload, = db.execute("select bytes from catalog join content using(id) where name=?",
                          (key.resource,)).fetchone()
    db.execute("commit")
    sink.execute("insert into result values(?,?,?,?,?,?)",
                 (key.session,key.task,key.recipient,1,payload,sum(payload)))
    rows = sink.execute("select * from journal").fetchall()
    check(len(rows)==1)
    actual=rows[0][4]
    check(actual==values[final[1]])
    check(rows[0][:-1]==(key.session,key.task,key.recipient,1,actual,sum(actual)))
    # This comparison is strictly post hoc with a separate copy of the plan.
    expected = values[final[0]]
    check(start<=published<=delivered<=request<=read<=rows[0][-1])
    timings = dict(publish=delivered-start, callback=delivered-published,
                   request=request-start, read=read-start, receipt=rows[0][-1]-start)
    if changed:
        check(delivered<=edit<=last_event<=released<=request)
        timings.update(update=released-edit,refresh=released-last_event)
    record = dict(t=timings,truth=actual==expected,actual=actual)
    if mode!="control":
        check(published<=first<=ready<=request)
        timings.update(first=first-start,ready=ready-start,since_event=ready-last_event)
        # Oracle comparison only after delivery. No stamp read on unchecked paths.
        fresh = tag==stamp(db)
        record.update(early=early, fresh=fresh)
        if mode in ("confirm","repair"):
            check(request<=confirmed<=read)
            timings.update(confirmed=confirmed-start,confirm_event=confirmed-last_event)
            record["checked"]=checked
    return record


def tally(cell, times, row, ref):
    t, b = row["t"], ref["t"]
    check(row["actual"]==ref["actual"] and row["truth"]==ref["truth"])
    cell["n"] += 1
    for k,v in t.items():
        times[k].append(v)
        if k in b:
            times["delta_"+k].append(v-b[k])
    if "early" not in row:
        return
    cell["stale"] += int(not row["fresh"])
    for stage,event,clockname in (("early","request","ready"), ("checked","read","confirmed")):
        if stage not in row:
            continue
        result=outcome(row[stage],row["truth"])
        cell[stage+"_"+result] += 1
        when=t[clockname]
        slack=min(t[event],b[event])-when
        times[stage+"_slack"].append(slack)
        eligible=result=="right" and when<=LIMIT and (stage=="checked" or row["fresh"])
        cell[stage+"_within"] += int(eligible)
        cell[stage+"_own"] += int(eligible and when<t[event])
        cell[stage+"_strict"] += int(eligible and slack>0)
        cell[stage+"_reserve"] += int(eligible and slack>50000)


def experiment():
    rng=Random(SEED)
    summary=defaultdict(Counter)
    measurements=defaultdict(lambda:defaultdict(list))
    with closing(sqlite3.connect(":memory:",isolation_level=None)) as db, \
         closing(sqlite3.connect(":memory:",isolation_level=None)) as sink:
        setup(db,sink)
        for block in range(N):
            key = Binding(101+block, 501+block, 3, 5, 33)
            ids = rng.sample(range(10000,10000000),3)
            objects = {k:Object(key.resource,5+(k=="B"),j) for k,j in zip("ABC",ids,strict=True)}
            values = {k:rng.randbytes(64) for k in objects}
            check(len(set(values.values()))==3)
            db.execute("delete from content")
            for k, obj in objects.items():
                db.execute("insert into content values(?,?)",(obj.publication,values[k]))
            cells=list(product(SCENES,LINKS))
            rng.shuffle(cells)
            for scene, link in cells:
                order=list(ARMS)
                rng.shuffle(order)
                group={m:run(db,sink,objects,values,key,scene,link,m) for m in order}
                for m,r in group.items():
                    tally(summary[".".join((m,link,scene))],measurements[m+"."+link],
                          r,group["control"])
    return dict(blocks=N,seed=SEED,sqlite=sqlite3.sqlite_version,fingerprints=fingerprints(),
                summary=summary, times_ns={k:{i:sample(x) for i,x in t.items()}
                                          for k,t in measurements.items()})


def verify(d):
    check(d["fingerprints"]==fingerprints())
    check((d["blocks"],d["seed"])==(N,SEED))
    check(len(d["summary"])==len(ARMS)*len(LINKS)*len(SCENES))
    for mode,link,scene in product(ARMS,LINKS,SCENES):
        cell=Counter(d["summary"][".".join((mode,link,scene))])
        check(cell["n"]==N)
        if mode=="control":
            check(dict(cell)=={"n":N})
            continue
        changed=scene not in ("stable","same_number")
        stale=changed and (mode=="once" or link=="drop")
        check(cell["stale"]==N*stale)
        wrong=stale and scene!="renewed" and link!="lost"
        check(cell["early_wrong"]==N*wrong)
        check(cell["early_unknown"]==N*(link=="lost"))
        check(cell["early_within"]<=N*(not stale))
        if mode in ("confirm","repair"):
            check(cell["checked_wrong"]==0)
            check(cell["checked_unknown"]==N*(link=="lost" or (mode=="confirm" and stale)))
        for s in ("early","checked"):
            if s=="checked" and mode not in ("confirm","repair"):
                continue
            check(sum(cell[s+"_"+k] for k in ("right","wrong","unknown"))==N)
            seq=[cell[s+"_"+k] for k in ("reserve","strict","own","within","right")]
            check(seq==sorted(seq) and min(seq)>=0)
    check(set(d["times_ns"])=={a+"."+b for a,b in product(ARMS,LINKS)})
    for name,times in d["times_ns"].items():
        mode=name.split(".")[0]
        fields={"publish","callback","update","refresh","request","read","receipt"}
        fields|={"delta_"+k for k in fields}
        if mode!="control":
            fields.update(("ready","first","since_event","early_slack"))
        if mode in ("confirm","repair"):
            fields.update(("confirmed","confirm_event","checked_slack"))
        check(fields==set(times))
        for k,r in times.items():
            n=4 if k.removeprefix("delta_") in ("update","refresh") else 6
            check(r["n"]==n*N)
            check(2*r["lo"]<=r["median2"]<=2*r["p95"]<=2*r["hi"])


if __name__=="__main__":
    check(sys.argv[1:] in (["--collect"],["--verify"]))
    if sys.argv[1]=="--collect":
        check(not TARGET.exists())
        d=experiment()
        verify(d)
        with TARGET.open("x", encoding="utf-8",newline="\n") as f:
            json.dump(d,f,indent=1,sort_keys=True)
            f.write("\n")
    d=json.loads(TARGET.read_text(encoding="utf-8"))
    verify(d)
    for mode,link in product(ARMS[1:], LINKS):
        counts=sum((Counter(v) for k,v in d["summary"].items()
                    if k.startswith(mode+"."+link+".")),Counter())
        print(mode,link,*[counts[k] for k in ("n","stale","early_right","early_wrong",
              "early_own","early_strict","checked_right","checked_own","checked_strict")])
