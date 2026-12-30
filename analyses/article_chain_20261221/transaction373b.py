"""A local receiver in an uncommitted transaction. No real documents or services."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
from random import Random
from secrets import randbits
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path[:0] = [str(HERE), str(LAB)]
from workflow_phase_review.task_volume import assess
from handoff373 import checksum, require, TIMEOUT

CASES = ("inside", "edge", "error", "second", "withdraw", "cancel", "late_error", "late_second")
MODES = ("totals", "side_cell", "all_cells")
KINDS = ("links", "body")
ARMS = ("control", "observe", "enforce")
WORK = (0, 128)


def plan(n, seed):
    rng = Random(seed)
    blocks = []
    for _ in range(n):
        size = rng.randint(8, 24)
        lo = rng.randint(1, size-5)
        hi = rng.randint(lo+2, size-2)
        blocks.append((size, lo, hi, rng.randint(hi+1, size-1)))
    jobs = list(product(range(n), KINDS, WORK, MODES, CASES))
    rng.shuffle(jobs)
    for i, kind, work, mode, case in jobs:
        yield i, blocks[i], kind, work, mode, case, rng.sample(ARMS, 3)


def packet(block, case, changed=False):
    n, lo, hi, more = block
    x = lo+1 if case == "inside" else hi if case == "edge" or (
        case.startswith("late_") and not changed) else more
    # Fixed identities 0..n-1 in product 0 and n..2n-1 in product 1.
    return tuple((d, d*n+p, int(p >= (n-x if d else x)))
                 for d in (0, 1) for p in range(n))


def observe(db, mode, policy):
    # No application case, supplemental job, future loss/rollback or outcome.
    totals = db.execute("""select count(*) filter(where d=0), count(*) filter(where d=1),
        count(*) filter(where dest=0), count(*) filter(where dest=1) from inbox""").fetchone()
    cells = ()
    if mode == "side_cell":
        cells = ((1, 0, db.execute("select count(*) from inbox where d=1 and dest=0").fetchone()[0]),)
    if mode == "all_cells":
        cells = tuple(db.execute("select d,dest,count(*) from inbox group by d,dest order by 1,2"))
    observation = (totals[:2], totals[2:], policy, cells)
    return observation, assess(*observation).status


def receipt(db, reader, kind, extra, block):
    # Only after commit/rollback. Separate reader, no access from the observer.
    reader.deserialize(db.serialize())
    rows = tuple(reader.execute("select d,part,dest from inbox order by part"))
    parts = [p for d,p,s in rows if d == s == 0]
    h = block[2]
    complete = all(k in parts for k in range(h+1))
    use = None
    if extra and complete:
        if kind == "links":
            reader.execute("drop table if exists temp.linked")
            reader.execute("create temp table linked as select a.part as i,b.part as j from inbox a "
                           "join inbox b on b.part=a.part+1 where a.d=0 and b.d=0 "
                           "and a.dest=0 and b.dest=0 and b.part<=?", (h,))
            use = ("links", tuple(reader.execute("select i,j from linked order by i")))
        else:
            reader.execute("drop table if exists temp.copied")
            reader.execute("create temp table copied as select part from inbox where d=0 and dest=0 and part<=?", (h,))
            use = ("body", tuple(reader.execute("select part from copied order by part")))
    return rows, use


def execute(db, reader, block, kind, work, mode, case, arm):
    db.execute("delete from inbox")
    db.execute("delete from other_work")
    initial = packet(block, case)
    revised = packet(block, case, True)
    policy = block[1:3]
    extra = case in ("second", "cancel", "late_second")
    withdraw = case in ("cancel", "withdraw")
    current = db.total_changes
    start = now()
    db.execute("begin")
    db.executemany("insert into inbox values(?,?,?)", initial)
    prepared = now()
    changed = db.total_changes-current
    if arm == "control":
        data, decision, at = None, None, None
    else:
        data, decision = observe(db, mode, policy)
        at = now()-start
    refuse = arm == "enforce" and decision == "violation"
    if not refuse and work:
        db.executemany("insert into other_work values(?)", ((j,) for j in range(work)))
    if not refuse and case.startswith("late_"):
        db.execute("delete from inbox")
        db.executemany("insert into inbox values(?,?,?)", revised)
    stop = now()-start
    db.execute("rollback" if withdraw or refuse else "commit")
    elapsed = now()-start
    # Keep only a trace of successfully executed items and the committed state, in memory.
    require(changed == len(initial), "incomplete batch")
    outcome = receipt(db, reader, kind, extra, block)
    return (prepared-start, at, stop, elapsed, data, decision), (initial, *outcome)


def collect(n, seed):
    logs, refs = [], []
    db, reader = (sqlite3.connect(":memory:", isolation_level=None) for _ in range(2))
    try:
        reader.execute("pragma temp_store=memory")
        db.execute("pragma temp_store=memory")
        db.executescript("create table inbox(d int,part int primary key,dest int);"
                         "create table other_work(item int)")
        for i, block, kind, work, mode, case, order in plan(n, seed):
            trace, reference = {}, {}
            for arm in order:
                trace[arm], reference[arm] = execute(db,reader,block,kind,work,mode,case,arm)
            logs.append(trace)
            refs.append((i,block,kind,work,mode,case,order,reference))
    finally:
        db.close()
        reader.close()
    return logs, refs


def over(items, block):
    if not items:
        return False
    n, lo, hi, _ = block
    require(len(items) == 2*n and set(p for _,p,_ in items) == set(range(2*n))
            and set((d,s) for d,_,s in items)==set(product(range(2),repeat=2))
            and all(d==p//n for d,p,_ in items)
            and sum(s for _,_,s in items)==n, "invalid routing")
    return not lo <= sum(1 for d,_,s in items if d==0 and s==0) <= hi


def evaluate(logs, refs, n):
    counts, clocks, paired = defaultdict(Counter), defaultdict(list), defaultdict(dict)
    seen = set()
    for trace, ref in zip(logs, refs, strict=True):
        i,block,kind,work,mode,case,order,answers = ref
        key = (i,kind,work,mode,case)
        require(key not in seen and set(order) == set(ARMS), "coverage")
        seen.add(key)
        require(answers["control"] == answers["observe"], "passive outcome changed")
        initial, base, use = answers["control"]
        second, final, kept = answers["enforce"]
        require(initial == second, "different initial assignments")
        wrong, past, remaining = [over(items,block) for items in (initial, base, final)]
        require((base == () if case in ("withdraw","cancel") else
                 base == packet(block, case, True)), "receiver output")
        op = "q3" if kind == "links" else "q5"
        subsidiary = case in ("second","cancel","late_second")
        q = op if subsidiary else "q0"
        h = block[2]
        goal = (kind, tuple((p,p+1) for p in range(h)) if kind=="links" else
                tuple((p,) for p in range(h+1)))
        require(use==(goal if past and subsidiary else None) and
                kept==(goal if remaining and subsidiary else None), "independent receipt")
        pre, at, stop, elapsed, obs, decision = trace["observe"]
        start_b, apply_at, stop_b, _, obs_b, decision_b = trace["enforce"]
        control = trace["control"][2]
        require(pre <= at <= stop <= elapsed and start_b <= apply_at <= stop_b
                and obs == obs_b and decision==decision_b and decision!="invalid", "incompatible")
        strict = at < min(stop, control, TIMEOUT)
        action_early = apply_at < min(stop_b, control, TIMEOUT)
        flag = decision == "violation"
        unknown = decision == "ambiguous"
        require(final == (() if flag else base), "unexpected rollback")
        pairs = {(d,s) for d,_,s in initial}
        direct = (pairs != set(product(range(2),repeat=2)) or
                  obs[:2] != ((block[0],block[0]),)*2)
        if case in CASES[2:]:
            paired[i,kind,work,mode,CASES.index(case)//2][subsidiary]=(obs,decision)
        record = dict(n=1, correct_cut=int(not unknown and flag==wrong),
            cut_wrong=int(wrong), found=int(flag and wrong), false=int(flag and not wrong),
            unknown=int(unknown), within=int(decision=="within"),
            missed=int(decision=="within" and wrong),
            strict=int(strict), strict_flag=int(flag and strict), budget=int(at<TIMEOUT),
            strict_answer=int(not unknown and flag==wrong and strict),
            enforced_early=int(action_early and flag),
            base_over=int(past), final_over=int(remaining), final_true_flag=int(past and flag),
            unneeded=int(flag and not past), unpredicted=int(past and not flag),
            goal_planned=int(subsidiary), goal_before=int(bool(use)), goal_after=int(bool(kept)),
            base_completed=int(bool(base)), retained=int(bool(final)),
            good_before=int(bool(base) and not past), good_after=int(bool(final) and not remaining),
            ordinary_done=int(bool(base) and not subsidiary),
            ordinary_kept=int(bool(final) and not subsidiary),
            total_only_flags=int(direct), total_only_misses=int(wrong and not direct),
            phase_excluded=int(not unknown and flag!=subsidiary),
            phase_exact=int(not unknown and flag==subsidiary),
            phase_strict=int(not unknown and flag==subsidiary and strict))
        labels = ("all",mode,case,mode+"/"+case,mode+"/"+q,mode+"/"+str(work),
                  mode+"/"+str(work)+"/"+q)
        for label in labels:
            counts[label].update(record)
        for k, v in (("ready",at),("capture_and_decide",at-pre),("control",control),
                     ("observe",stop),("act",apply_at)):
            clocks[mode+"/"+str(work)+"/"+k].append(v)
    require(len(seen)==n*96 and len(paired)==n*36
            and all(pair[True]==pair[False] for pair in paired.values()), "pair mismatch")
    timing = {k:dict(n=len(a), med=(sorted(a)[len(a)//2-1]+sorted(a)[len(a)//2])/2,
                     p95=sorted(a)[(95*len(a)+99)//100-1], maximum=max(a)) for k,a in clocks.items()}
    return dict(paired_equal=len(paired),counts=counts,timing=timing)


def run():
    smoke = sys.argv[1:]==["--smoke"]
    n, seed = (2, 330) if smoke else (24, randbits(96))
    path = HERE/"results373b.json"
    if not smoke:
        require(not sys.argv[1:] and not path.exists() and not (HERE/"seal373b.json").exists(), "args or archive")
    logs, refs = collect(n, seed)
    if not smoke:
        from channel368 import commit
        seal = commit(logs,dict(seed=str(seed),reference=checksum(refs)),"seal373b.json")
        require(checksum(refs)==seal["reference"],"receiver observations changed")
    result = evaluate(logs,refs,n)
    if not smoke:
        with path.open("x", encoding="utf8",newline="\n") as f:
            json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=2)
            f.write("\n")
    print(result["paired_equal"], result["counts"]["side_cell"])


if __name__=="__main__":
    run()
