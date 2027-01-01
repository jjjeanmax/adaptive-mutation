"""449. Passive version evidence versus actual bytes received by one local service."""
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now


HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))
from phase_revision449 import Binding, Object, Order, Finding, assess

TARGET = HERE / "revision449.json"
N, SEED = 32, 449017
ARMS = ("control", "number", "publication", "at_read")
LINKS = ("full", "lost", "foreign", "expired")
# Local catalog indexes. Tuple = (expected, observed) at the two instants.
# C is a different immutable publication under the same public number as A.
SCENES = {
    "stable": ("AA", "AA"),
    "updated": ("BB", "BB"),
    "old": ("BA", "BA"),
    "ahead": ("AB", "AB"),
    "same_number": ("AC", "AC"),
    "late": ("AA", "AC"),
    "restored": ("AC", "AA"),
    "renewed": ("AA", "BB"),
}
OUTCOMES = ("right", "wrong", "unknown")
CLOCKS = ("ready_ns", "from_plan_ns", "request_ns", "read_ns",
          "request_slack_ns", "read_slack_ns", "receipt_ns")
LIMIT = 250_000_000


def check(ok, *data):
    if not ok:
        raise ValueError(data)


def setup(db, sink):
    db.execute("pragma temp_store=MEMORY")
    sink.execute("pragma temp_store=MEMORY")
    db.executescript("""
        create table content(id integer primary key, bytes blob not null);
        create table catalog(name integer primary key, version integer, id integer);
        create table orders(sid integer, task integer, epoch integer, recipient integer,
                            name integer, version integer, id integer);
        create table life(parent integer, continuation integer);
    """)
    sink.create_function("tick", 0, now)
    sink.executescript("""
        create table result(sid integer, task integer, recipient integer, seq integer,
                            bytes blob, output integer, primary key(sid,task,recipient,seq));
        create table journal(sid integer, task integer, recipient integer, seq integer,
                             bytes blob, output integer, received integer);
        create trigger receipt after insert on result begin
            insert into journal values(new.sid,new.task,new.recipient,new.seq,
                                        new.bytes,new.output,tick());
        end;
    """)


def install(db, objects, key, pair):
    expected, seen = (objects[k] for k in pair)
    db.execute("delete from orders")
    db.execute("insert into orders values(?,?,?,?,?,?,?)",
               (*vars(key).values(), expected.public_number, expected.publication))
    db.execute("insert or replace into catalog values(?,?,?)",
               (seen.resource, seen.public_number, seen.publication))


def snapshot(db, link):
    a = db.execute("select * from orders").fetchone()
    key = Binding(*a[:5])
    plan = Order(key, Object(*a[4:]))
    if link == "lost":
        plan = None
    elif link in ("foreign", "expired"):
        old = replace(key, task=key.task+1) if link == "foreign" else replace(key, epoch=key.epoch-1)
        plan = replace(plan, binding=old)
    observed = db.execute("select * from catalog where name=?", (key.resource,)).fetchone()
    return key, plan, Object(*observed)


def execute(db, sink, objects, content, key, scene, link, arm, extra, child):
    before, after = SCENES[scene]
    sink.execute("delete from result")
    sink.execute("delete from journal")
    db.execute("delete from life")
    db.execute("insert into life values(1,?)", (child,))
    start = now()
    install(db, objects, key, before)
    # Copy the independent authorized bytes; never send them to the observer.
    approved = content[before[0]]
    active = now()
    early = arm in ("number", "publication")
    if early:
        evidence = snapshot(db, link)
        finding = assess(*evidence, number_only=(arm=="number"))
        ready = now()
    if before != after:
        if before[0] != after[0]:
            key = replace(key, epoch=key.epoch+1)
        install(db, objects, key, after)
        approved = content[after[0]]
    request = now()
    db.execute("begin immediate")
    if not early:
        if arm == "at_read":
            evidence = snapshot(db, link)
            finding = assess(*evidence)
            ready = now()
        else:
            evidence = finding = ready = None
    read = now()
    payload, = db.execute("select bytes from catalog join content using(id) where name=?",
                          (key.resource,)).fetchone()
    db.execute("commit")
    # Only the recipient uses the hidden branch instruction.
    total = sum(payload)
    output = sum(v*v for v in payload) if extra else total
    address = (key.session,key.task,key.recipient)
    sink.execute("insert into result values(?,?,?,?,?,?)", (*address, 1, payload, output))
    db.execute("update life set parent=0")
    closed = now()
    live, = db.execute("select parent or continuation from life").fetchone()
    if child:
        sink.execute("insert into result values(?,?,?,?,?,?)", (*address, 2, payload, output+1))
        db.execute("update life set continuation=0")
    ended = now()
    check(live == child and not db.execute("select parent or continuation from life").fetchone()[0])
    rows = sink.execute("select * from journal order by seq").fetchall()
    check(len(rows)==1+child)
    check(start<=active<=request<=read<=rows[0][-1]<=closed<=ended)
    if child:
        check(closed<=rows[1][-1]<=ended)
    if early:
        check(active<=ready<=request)
    elif arm == "at_read":
        check(request<=ready<=read)
    # Classify the actual use from its result, with no branch value as input.
    observed = rows[0][4]
    check(observed == content[after[1]])
    outcomes = (sum(observed), sum(map(lambda x: x**2, observed)))
    check(outcomes[0]!=outcomes[1])
    use = outcomes.index(rows[0][5])
    check(use==extra)
    for i, row in enumerate(rows):
        check(row[:-1] == (*address,i+1,observed,outcomes[use]+i))
    effective = observed == approved
    initial = content[before[1]] == content[before[0]]
    return dict(observed=observed, use=use, evidence=evidence, effective=effective, initial=initial,
                finding=finding, child=live, records=len(rows), preparation=active-start,
                request=request-active, read=read-active, receipt=rows[0][-1]-active,
                ready=None if ready is None else ready-active)


def outcome(finding, truth):
    if finding == Finding.INDETERMINATE:
        return "unknown"
    return "right" if (finding==Finding.CONSISTENT)==truth else "wrong"


def mark(cell, clocks, row, pair, arm):
    n, at = row["ready"], row["finding"]
    cell["n"] += 1
    cell[outcome(at,row["effective"])] += 1
    truth = row["effective"] if arm=="at_read" else row["initial"]
    cell["snapshot_"+outcome(at,truth)] += 1
    ok = outcome(at,row["effective"]) == "right"
    check(row["child"]==pair["child"] and row["use"]==pair["use"])
    check(row["observed"]==pair["observed"] and row["effective"]==pair["effective"])
    if at==Finding.INCONSISTENT and row["effective"]:
        cell["false_alert"] += 1
    if at==Finding.CONSISTENT and not row["effective"]:
        cell["false_clear"] += 1
    cell["within"] += int(ok and n<=LIMIT)
    for instant in ("request","read"):
        left = row[instant]-n
        slack = min(left, pair[instant]-n)
        cell["own_"+instant] += int(ok and n<=LIMIT and left>0)
        cell["strict_"+instant] += int(ok and n<=LIMIT and slack>0)
        cell["margin_"+instant] += int(ok and n<=LIMIT and slack>50000)
        clocks[instant+"_slack_ns"].append(slack)
        clocks[instant+"_ns"].append(row[instant])
    clocks["ready_ns"].append(n)
    clocks["from_plan_ns"].append(n+row["preparation"])
    clocks["receipt_ns"].append(row["receipt"])

def sample(values):
    seq = sorted(values)
    return dict(n=len(seq), lo=seq[0], median2=seq[len(seq)//2-1]+seq[len(seq)//2],
                p95=seq[(95*len(seq)+99)//100-1], hi=seq[-1])


def experiment():
    rng = Random(SEED)
    summary = defaultdict(Counter)
    clocks = defaultdict(lambda:defaultdict(list))
    cases = Counter()
    control_times = defaultdict(list)
    paired = Counter()
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as db, \
         closing(sqlite3.connect(":memory:", isolation_level=None)) as sink:
        setup(db,sink)
        for block in range(N):
            child = block%2
            key = Binding(100+block,200+block,5,12,25)
            ids = rng.sample(range(1000,10000000),3)
            objects = {k:Object(key.resource,10+(k=="B"),j) for k,j in zip("ABC",ids,strict=True)}
            content = {k:rng.randbytes(64) for k in objects}
            check(len(set(content.values()))==3)
            db.execute("delete from content")
            for k, obj in objects.items():
                db.execute("insert into content values(?,?)",(obj.publication,content[k]))
            cells = list(product(SCENES, LINKS))
            rng.shuffle(cells)
            for scene,link in cells:
                order = list(product(ARMS, (0,1)))
                rng.shuffle(order)
                group = {}
                for arm, extra in order:
                    row = execute(db,sink,objects,content,key,scene,link,arm,extra,child)
                    group[arm,extra] = row
                    cases["executions"] += 1
                    cases["receipts"] += row["records"]
                    cases["continuations"] += row["child"]
                for arm in ARMS:
                    a,b = group[arm,0],group[arm,1]
                    check(a["use"]!=b["use"] and a["observed"]==b["observed"])
                    check(a["evidence"]==b["evidence"] and a["finding"]==b["finding"])
                    paired[arm] += 1
                    for extra in (0,1):
                        row = group[arm,extra]
                        if arm=="control":
                            for instant in ("request","read","receipt"):
                                control_times[instant+"_ns"].append(row[instant])
                        else:
                            label = ".".join((arm,link,scene))
                            mark(summary[label],clocks[arm+"."+link],row,group["control",extra],arm)
    return dict(blocks=N,seed=SEED,sqlite=sqlite3.sqlite_version,cases=cases,paired=paired,
                fingerprints=ids_for_run(),summary=dict(summary),
                times={k:{i:sample(x) for i,x in t.items()} for k,t in clocks.items()},
                controls={i:sample(x) for i,x in control_times.items()})


def ids_for_run():
    paths = (HERE/"PLANREV449.md", HERE/"revision449.py", LAB/"phase_revision449.py")
    return {p.name:sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest() for p in paths}


def verify(d):
    check(d["fingerprints"]==ids_for_run() and d["blocks"]==N and d["seed"]==SEED)
    executions = N*len(SCENES)*len(LINKS)*len(ARMS)*2
    check(d["cases"] == dict(executions=executions, receipts=3*executions//2, continuations=executions//2))
    check(d["paired"]=={k:executions//(2*len(ARMS)) for k in ARMS})
    check(len(d["summary"])==len(SCENES)*len(LINKS)*3)
    for arm,link,scene in product(ARMS[1:], LINKS, SCENES):
        label = ".".join((arm,link,scene))
        row = Counter(d["summary"][label])
        check(all(type(v) is int and 0<=v<=2*N for v in row.values()))
        check(row["n"]==2*N and sum(row[x] for x in OUTCOMES)==row["n"])
        check(sum(row["snapshot_"+x] for x in OUTCOMES)==row["n"])
        check(row["wrong"]==row["false_clear"]+row["false_alert"])
        check(row["unknown"]==row["snapshot_unknown"]==2*N*(link!="full"))
        if link=="full":
            wrong = {"number":{"same_number","late"},"publication":{"late","restored"},
                     "at_read":set()}[arm]
            check(row["wrong"]==2*N*(scene in wrong),label)
            check(row["false_alert"]==2*N*(arm=="publication" and scene=="restored"))
            check(row["snapshot_wrong"]==2*N*(arm=="number" and scene in ("same_number","restored")))
        for k in ("request","read"):
            check(row["margin_"+k]<=row["strict_"+k]<=row["own_"+k]<=row["within"]<=row["right"])
        check(row["strict_request"]<=row["strict_read"])
        check(row["own_request"]<=row["own_read"])
        if arm=="at_read":
            check(row["own_request"]==0)
    check(set(d["times"])=={a+"."+k for a,k in product(ARMS[1:],LINKS)})
    check(set(d["controls"])=={"request_ns","read_ns","receipt_ns"})
    for key, times in {**d["times"], "control":d["controls"]}.items():
        if key!="control":
            check(set(times)==set(CLOCKS))
        for k,t in times.items():
            check(t["n"]==2*N*len(SCENES)*(len(LINKS) if key=="control" else 1))
            check(2*t["lo"]<=t["median2"]<=2*t["p95"]<=2*t["hi"])
            if "slack" not in k:
                check(t["lo"]>=0)


if __name__=="__main__":
    check(sys.argv[1:] in (["--collect"],["--verify"]))
    if sys.argv[1]=="--collect":
        check(not TARGET.exists())
        result=experiment()
        verify(result)
        with TARGET.open("x", encoding="utf-8", newline="\n") as f:
            json.dump(result,f,indent=1,sort_keys=True)
            f.write("\n")
    doc=json.loads(TARGET.read_text(encoding="utf-8"))
    verify(doc)
    print(doc["cases"])
    for mode in ARMS[1:]:
        counts=sum((Counter(v) for k,v in doc["summary"].items()
                    if k.startswith(mode+".full.")), Counter())
        print(mode,dict(counts))
