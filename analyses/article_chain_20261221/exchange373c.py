"""One in-memory application, controlled synthetic parts only. No external recipients."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
from random import Random
from secrets import randbits
import sqlite3
import sys
from time import perf_counter_ns as now
from statistics import median

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from transaction373b import observe, require, checksum, packet

RULES = ("control", "stop", "count", "keep", "phase", "oracle")
STATES = ("edge", "error", "late_error", "withdraw")
GOALS = ("ordinary", "rim", "core")
KINDS = ("links", "body")
OPTIONS = ("flex", "fixed")


def jobs(n, seed):
    rng = Random(seed)
    buckets = []
    for _ in range(n):
        size = rng.randint(12,22)
        top = rng.randint(6,size-3)
        high = top+rng.randint(1,min(3,size-top-1))
        block = (size,top-3,top,high)
        buckets.append((block, tuple(rng.sample(range(10000,10000000),2*size))))
    order = list(product(range(n), KINDS, STATES, OPTIONS, GOALS))
    rng.shuffle(order)
    for i,kind,state,choice,goal in order:
        block, values = buckets[i]
        size, lo, hi, more = block
        initial = packet(block,state)
        last = packet(block,state,True)
        x = hi if state=="edge" else more
        # The complete primary assignment is known before first delivery.
        pins = (tuple(range(x))+(size,), (size-1,2*size-1)) if choice=="fixed" else (
                (0,1,size), (size-1,2*size-1))
        yield ((i,kind,state,choice,goal), block, values, initial, last, pins, rng.sample(RULES,6))


def choose(db, policy, pins, kind, rule, privileged=None):
    """No case label, future outcome or subsidiary task identity in online arms."""
    if rule == "control":
        return False, None, ()
    obs, status = observe(db,"side_cell",policy)
    if status not in ("violation","within"):
        return True, obs, ()
    bad = status=="violation"
    if rule == "phase":
        mask = ("q3" if kind=="links" else "q5") if bad else "q0"
        bad = mask in ("q3","q5")
    if not bad or (rule == "oracle" and privileged is None):
        return False, obs, ()
    if rule == "stop":
        return True, obs, ()
    rows,cols,_,side = obs
    x = cols[0]-side[0][2]
    count = x-policy[1]
    require(count>0, "upper violation expected in this design")
    moves = []
    for d in (0,1):
        ids = db.execute("select part from inbox where d=? and dest=? order by part desc",(d,d))
        candidates = [p for p, in ids if rule=="count" or p not in pins[d]]
        if len(candidates)<count:
            return True, obs, ()
        moves.extend((1-d,p) for p in candidates[:count])
    db.executemany("update inbox set dest=? where part=?", moves)
    return False, obs, tuple(moves)


def downstream(db, reader, kind, wanted, pins):
    reader.deserialize(db.serialize())
    received = tuple(reader.execute("select part,dest from inbox order by part"))
    sums = []
    for dest in (0,1):
        placeholders = ",".join("?" for _ in pins[dest])
        sums.append(reader.execute("select count(*),sum(val) from inbox where dest=? "
                      "and part in ("+placeholders+")",(dest,)+pins[dest]).fetchone())
    output = ()
    if wanted:
        reader.execute("delete from temp.result")
        if kind=="links":
            reader.execute("insert into temp.result select a.val,b.val from inbox a "
                         "join inbox b on b.part=a.part+1 where a.part=? and b.part=? "
                         "and a.dest=0 and b.dest=0", wanted)
        else:
            reader.execute("insert into temp.result select val,null from inbox where dest=0 "
                           "and part in (?,?) order by part", wanted)
        output = tuple(reader.execute("select a,b from temp.result order by rowid"))
    return received,tuple(sums),output


def collect(n,seed):
    traces, refs = [], []
    db,reader = (sqlite3.connect(":memory:",isolation_level=None) for _ in range(2))
    try:
        db.executescript("pragma temp_store=memory; create table inbox(d int, part int primary key,"
                         "dest int,val int)")
        reader.executescript("pragma temp_store=memory; create temp table result(a int,b int)")
        for key, block, values, initial, last, pins, order in jobs(n,seed):
            _,kind,state,_,goal = key
            size,lo,hi,more = block
            wanted = {"core":(0,1),"rim":(hi-1,hi),"ordinary":()}[goal]
            trace, answers = {}, {}
            for rule in order:
                db.execute("delete from inbox")
                start = now()
                db.execute("begin")
                db.executemany("insert into inbox values(?,?,?,?)",
                               ((d,p,s,values[p]) for d,p,s in initial))
                if initial!=last:
                    db.execute("delete from inbox")
                    db.executemany("insert into inbox values(?,?,?,?)",
                                   ((d,p,s,values[p]) for d,p,s in last))
                withdrawn = state=="withdraw"
                before = now()
                privileged = (kind,goal) if rule=="oracle" and wanted else None
                stop, obs, moves = (False,None,()) if withdrawn else choose(
                    db,(lo,hi),pins,kind,rule,privileged)
                done = now()
                db.execute("rollback" if stop or withdrawn else "commit")
                end = now()
                trace[rule] = (stop,obs,moves,done-before,end-start)
                answers[rule] = downstream(db,reader,kind,wanted,pins)
            traces.append(trace)
            refs.append((key,block,values,last,pins,order,answers))
    finally:
        reader.close()
        db.close()
    return traces,refs


def evaluate(logs,refs,n):
    groups, timing = defaultdict(Counter),defaultdict(list)
    signatures = defaultdict(set)
    unique = set()
    for trace,ref in zip(logs,refs,strict=True):
        key,block,values,last,pins,order,answers = ref
        i,kind,state,choice,goal = key
        size,lo,hi,more = block
        require(key not in unique and set(order)==set(RULES),"duplicate")
        unique.add(key)
        revoked = state=="withdraw"
        original = tuple((p,s) for _,p,s in last)
        require(answers["control"][0]==(() if revoked else original),"control")
        require(answers["phase"]==answers["keep"] and
                trace["phase"][:3]==trace["keep"][:3], "policy difference")
        need = tuple((len(ids),sum(values[p] for p in ids)) for ids in pins)
        target = (0,1) if goal=="core" else (hi-1,hi)
        expected = (((values[target[0]],values[target[1]]),) if kind=="links" else
                    tuple((values[j],None) for j in target))
        origin_success = answers["control"][2]==expected
        for rule in RULES:
            stopped,obs,moves,duration,total = trace[rule]
            if rule!="oracle":
                signatures[key[:-1],rule].add((pins,stopped,obs,moves))
            received,sums,out = answers[rule]
            valid = bool(received)
            x = sum(p<size and s==0 for p,s in received)
            wrong = valid and not lo<=x<=hi
            require(valid == (not revoked and not stopped), "commit")
            delivered = set(received)
            if valid:
                require(len(delivered)==len(original) and sorted(p for p,_ in received)==list(range(2*size))
                        and sum(s for _,s in received)==size and 0<x<size, "row/col integrity")
                changed = set(original)-delivered
                require(len(changed)==len(moves)==(2*(more-hi) if moves else 0), "move count")
            primary = sums==need
            goal_ok = out==expected
            require(primary==all((p,s) in delivered for s in (0,1) for p in pins[s]), "pin sum")
            require(goal_ok==(goal!="ordinary" and all((p,0) in delivered for p in target)), "app")
            require(not goal_ok or origin_success, "new goal")
            if rule in ("keep","phase"):
                require(not wrong and (primary or not valid), "unusable repair")
            if not revoked:
                timing[rule+"/handler"].append(duration)
                timing[rule+"/total"].append(total)
            row = dict(n=1,revoked=int(revoked),eligible=int(not revoked),committed=int(valid),
                       over=int(wrong),primary=int(primary),usable=int(primary and not wrong),
                       ordinary=int(not revoked and goal=="ordinary"),
                       ordinary_done=int(primary and goal=="ordinary"),
                       assigned=int(goal!="ordinary"),goal_base=int(origin_success),
                       goal=int(goal_ok),prevented=int(origin_success and not goal_ok),
                       stopped=int(stopped),exchanges=int(bool(moves)),positions=len(moves))
            for label in ("all",choice,state,goal,kind,choice+"/"+goal,choice+"/"+state):
                groups[rule+"/"+label].update(row)
    require(len(unique)==48*n and len(signatures)==80*n and
            all(len(x)==1 for x in signatures.values()),"coverage or use of hidden label")
    return dict(counts=groups, equal=len(signatures),
                timing={k:dict(n=len(v),median=median(v),p95=sorted(v)[(95*len(v)+99)//100-1],
                               maximum=max(v)) for k,v in timing.items()})


def run():
    smoke = sys.argv[1:]==["--smoke"]
    n, seed = (2,11) if smoke else (24,randbits(96))
    path = HERE/"results373c.json"
    if not smoke:
        require(not sys.argv[1:] and not path.exists() and not (HERE/"seal373c.json").exists(), "args or archive")
    logs,refs = collect(n,seed)
    if not smoke:
        from channel368 import commit
        seal = commit(logs,dict(seed=str(seed),reference=checksum(refs)),"seal373c.json")
        require(checksum(refs)==seal["reference"],"receiver changed")
    result = evaluate(logs,refs,n)
    if not smoke:
        with path.open("x", encoding="utf8",newline="\n") as f:
            json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=2)
            f.write("\n")
    print(result["equal"], result["counts"]["keep/all"])


if __name__=="__main__":
    run()
