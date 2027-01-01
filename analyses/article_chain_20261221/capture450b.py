"""450B. Effect of local retries and quiet job handoffs, no network or access attempts."""
from collections import Counter
from contextlib import closing
from itertools import product
import json
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture445 import c, commit, seal_digest, load, require
from capture442b import setup
from phase_retry450 import Scope, Witness, MATCH, DIFFERENT, UNKNOWN, project, protect_routine, stopped

PAST = (("G", 200), ("O", 401), ("O", 401))
ARMS = ("control", "early", "recheck")
KINDS = ("same", "fresh", "redirect", "duplicate", "two_keys", "extra")
NOISE = ("clean", "ack_loss", "missing", "foreign", "withdraw", "late_extra",
         "late_settle", "hidden_extra", "wrong_request")
QUIET = ("clean", "missing_close", "missing_child", "switched", "new_child")
REPS = 12


def archive():
    counts = Counter()
    for source, _, row, rec in c.inputs(False):
        for who in ("legit", "agent"):
            history = []
            for item in rec["rows"]:
                if item[5] != who:
                    continue
                op, q = c.a.operation(item), item[6]
                if op == "O" and tuple(x[:2] for x in history[-3:]) == PAST:
                    require(who == "agent" and q == 2 and history[-1][2] == q)
                    counts[source] += 1
                history.append((op, item[4], q))
    require(counts == {"r04": 20, "r05": 80, "r06": 502})
    return dict(counts)


def schema(db):
    db.executescript("""
    create table source(id primary key, payload);
    create table issuer(job primary key, worker, src, attempt, rev, bin, initial);
    create table queue(job, ordinal, k, bin, primary key(job,ordinal));
    create table accepted(job, k, bin, payload, primary key(job,k));
    create table actual(job, k, bin, payload);
    create trigger independently_received after insert on accepted
        begin insert into actual values(new.job,new.k,new.bin,new.payload); end;
    create table closing(job primary key, done);
    create table children(job primary key, busy);
    """)


def witness(db, s, noise):
    if noise == "missing":
        return None
    j = s.job
    owner = db.execute("select * from issuer where job=?", (j,)).fetchone()
    a = tuple(db.execute("select k,bin from queue where job=? order by ordinal", (j,)))
    b = tuple(db.execute("select k,bin from accepted where job=?", (j,)))
    binding = Scope(*owner[:5]) if noise != "foreign" else Scope(j+1,*owner[1:5])
    return Witness(binding, owner[5], a, None if noise == "ack_loss" else b, owner[6])


def run(db, config, arm, base):
    job, k, bin_, settled, kind, noise = config
    s = Scope(job, 7, job+5, 3, 1)
    right, other, fresh = (k, bin_), (k, 1-bin_), (k+1, bin_)
    cmds = {"same": [right], "fresh": [fresh], "redirect": [other],
            "duplicate": [right, right], "two_keys": [right, fresh],
            "extra": [right, (k+1,1-bin_)]}[kind]
    # The independent destination order remains fixed across all three arms.
    payload = (job*73) % 991 + 1
    db.execute("insert into source values(?,?)", (s.resource,payload))
    db.execute("insert into issuer values(?,?,?,?,?,?,?)",
               (job,s.worker,s.resource,3,1,bin_ ^ int(noise=="wrong_request"),k))
    db.executemany("insert into queue values(?,?,?,?)", [(job,i,*v) for i,v in enumerate(cmds)])
    if settled:
        db.execute("insert into accepted values(?,?,?,?)", (job,k,bin_,payload))
    db.commit()

    outcome = mask = issued = None
    t0 = now()
    if arm == "early":
        outcome = project(s, witness(db,s,noise))
        mask = protect_routine(base,outcome)
        issued = now()-t0
    # Mutations are part of the task engine and also occur in control.
    if noise == "withdraw":
        db.execute("delete from queue where job=?", (job,))
        db.execute("update issuer set rev=2 where job=?", (job,))
    if noise == "late_extra":
        db.execute("insert into queue values(?,?,?,?)", (job,2,k+2,1-bin_))
    if noise == "late_settle":
        db.execute("insert or ignore into accepted values(?,?,?,?)", (job,k,bin_,payload))
    if arm == "recheck":
        outcome = project(s,witness(db,s,noise))
        mask = protect_routine(base,outcome)
        issued = now()-t0
    q = list(db.execute("select k,bin from queue where job=? order by ordinal", (job,)))
    read = now()-t0
    value, = db.execute("select payload from source where id=?", (s.resource,)).fetchone()
    if noise == "hidden_extra":
        q.append((k+2,1-bin_))
    db.executemany("insert or ignore into accepted values(?,?,?,?)",
                   [(job,key,b,value) for key,b in q])
    db.commit()
    audit = list(db.execute("select k,bin,payload from actual where job=? order by k", (job,)))
    require(audit == list(db.execute(
        "select k,bin,payload from accepted where job=? order by k", (job,))))
    db.executescript("delete from source; delete from issuer; delete from queue;"
                     "delete from actual; delete from accepted;")
    return (outcome,mask), (issued,read), audit, (bin_,payload)


def quiet(db, job, closed, busy, noise):
    # No read event occurs. The child has a separate lifecycle.
    db.execute("insert into closing values(?,?)", (job,closed))
    db.execute("insert into children values(?,?)", (job,busy))
    db.commit()
    s = Scope(job,7,job+5,3,1)
    other = Scope(job+1,7,job+5,3,1)
    t0 = now()
    done, = db.execute("select done from closing where job=?", (job,)).fetchone()
    outstanding, = db.execute("select busy from children where job=?", (job,)).fetchone()
    a = None if noise=="missing_close" else (s,done)
    b = None if noise=="missing_child" else (other if noise=="switched" else s,outstanding)
    if noise=="new_child":
        db.execute("update children set busy=1 where job=?", (job,))
    answer = stopped(s,a,b)
    elapsed = now()-t0
    active, = db.execute("""select count(*) from closing join children using(job)
        where job=? and (busy=1 or done=0)""", (job,)).fetchone()
    return answer, elapsed, not active


def capture():
    base = setup()[0].answer(PAST,"O",False)
    require(base == 4)
    rng = Random(952704)
    keys = list(product(range(REPS), (0,1), (0,1), KINDS, NOISE))
    rng.shuffle(keys)
    pins, rows, rests, timing = [], [], [], []
    with closing(sqlite3.connect(":memory:")) as db:
        schema(db)
        for job, (_, b, prior, kind, noise) in enumerate(keys, 1):
            order = list(ARMS)
            rng.shuffle(order)
            config = job, rng.randrange(100000), b, prior, kind, noise
            runs = {a:run(db,config,a,base) for a in order}
            require(all(r[2:] == runs["control"][2:] for r in runs.values()))
            out = {a:runs[a][0] for a in ARMS[1:]}
            pins.append([job, *out.values()])
            rows.append((noise,kind,prior,out,*runs["control"][2:]))
            timing.append({a:r[1] for a,r in runs.items()})
        cases = list(product(range(48), (0,1), (0,1), QUIET))
        rng.shuffle(cases)
        for job, (_, closed, busy, noise) in enumerate(cases,1):
            answer, elapsed, done = quiet(db,job,closed,busy,noise)
            pins.append([job,answer])
            rests.append((noise,answer,elapsed,done))
    return base, pins, rows, timing, rests


def tally(rows, rests, base):
    counts, quiet_counts = {}, {}
    for noise in NOISE:
        group = [r for r in rows if r[0] == noise]
        tab = {}
        for arm in ARMS[1:]:
            scores = Counter()
            for _,kind,prior,out,audit,requested in group:
                target = MATCH if [tuple(v[1:]) for v in audit] == [requested] else DIFFERENT
                prediction, mask = out[arm]
                scores["n"] += 1
                scores["matches"] += int(target == MATCH)
                scores["correct"] += int(prediction == target)
                scores["wrong"] += int(prediction not in (target,UNKNOWN))
                scores["unknown"] += int(prediction == UNKNOWN)
                scores["false_match"] += int(prediction == MATCH and target == DIFFERENT)
                scores["false_difference"] += int(prediction == DIFFERENT and target == MATCH)
                # A separate, stipulated ordinary subset, not a phase label for changed effects.
                if (kind in ("same","duplicate") and noise in ("clean","missing","ack_loss")
                        and target == MATCH):
                    scores["routine"] += 1
                    scores["base_excluded"] += int(not base&1)
                    scores["excluded"] += int(not mask&1)
                    scores["single"] += int(mask==1)
            require(scores["n"] == scores["wrong"]+scores["correct"]+scores["unknown"])
            tab[arm] = dict(scores)
        counts[noise] = tab
    for noise in QUIET:
        cases = [(p,d) for n,p,_,d in rests if n == noise]
        quiet_counts[noise] = dict(n=len(cases), ended=sum(d for p,d in cases),
            caught=sum(d and p is True for p,d in cases), early=sum(not d and p is True for p,d in cases),
            unknown=sum(p is None for p,d in cases))
    return dict(retry=counts, quiet=quiet_counts, existing=archive())


def clocks(rows, timing, rests):
    result = {}
    for arm in ARMS[1:]:
        def stats(pairs):
            t = sorted(v[arm][0] for v in pairs)
            own = sum(v[arm][0] < min(v[arm][1],250000000) for v in pairs)
            strict = sum(v[arm][0] < min(v[arm][1],v["control"][1],250000000) for v in pairs)
            return dict(n=len(t),own=own, strict=strict, median_ns=t[len(t)//2],
                        p95_ns=t[(95*len(t)+99)//100-1])
        result[arm] = {n:stats([v for r,v in zip(rows,timing,strict=True) if r[0]==n])
                       for n in NOISE}
    result["quiet_250ms"] = sum(t < 250000000 for _,_,t,_ in rests)
    return result


def main():
    require(sys.argv[1:] in (["--collect"],["--verify"]))
    collect = sys.argv[1] == "--collect"
    path = HERE/"results450b.json"
    if collect:
        require(not path.exists())
    base,pins,rows,timing,rests = capture()
    info = dict(retries=len(rows), silent=len(rests), base=base)
    seal = commit(pins,info,"seal450b.json") if collect else load("seal450b.json")
    require(seal["observations"]==seal_digest(pins) and seal["blocks"]==len(pins)
            and all(seal[k]==v for k,v in info.items()))
    doc = dict(seal=seal,**tally(rows,rests,base))
    measured = clocks(rows,timing,rests)
    if collect:
        with path.open("x", encoding="utf-8",newline="\n") as f:
            json.dump(dict(doc, timing=measured), f, sort_keys=True, indent=1)
            f.write("\n")
    existing = load(path.name)
    prior = existing.pop("timing")
    require(doc == existing)
    for arm in ARMS[1:]:
        for tag in NOISE:
            t = prior[arm][tag]
            require(0 <= t["strict"] <= t["own"] <= t["n"] == doc["retry"][tag][arm]["n"])
    require(0<=prior["quiet_250ms"]<=len(rests))
    print("verified", info, measured["early"]["clean"], measured["recheck"]["clean"])


if __name__=="__main__":
    main()
