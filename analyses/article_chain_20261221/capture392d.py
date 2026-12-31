"""Time the choice, one private dispatch lookup, and actual local delivery."""
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import subprocess
import sys
import threading
import time
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture392 import (Batch, OPERATIONS, accept, solve, project, prepare, Service,
                        check, digest, save, DEADLINE)
from phase_dispatch_question import ask, resolve

METHODS = ("base", "first", "pairs", "phase")
WAIT = 5_000_000


def recipes(count):
    rng = Random(392401)
    groups = []
    for delayed, length, widths in ((False, count, (3, 4, 6)), (True, count, (3, 4, 6))):
        for block in range(length):
            for op in OPERATIONS:
                for n in widths:
                    perm = lambda: tuple(rng.sample(range(n), n))
                    ij, jk, order = perm(), perm(), perm()
                    roles = rng.randrange(1, (1 << n)-1)
                    labels = tuple(bool(roles & 1 << i) for i in range(n))
                    # Alternatives are selected without conditioning on assignments.
                    noise = tuple(tuple(rng.randrange(1, n) for _ in range(n)) for _ in range(3))
                    drops = tuple(rng.randrange(n) for _ in range(3))
                    swap = (labels.index(True), labels.index(False))
                    plan = (op, ij, jk, order, labels, noise, drops, swap)
                    modes = ("partial", "one_per_table", "no_ik", "swapped")
                    for mode in modes:
                        arms = ["control"] + list(METHODS)
                        rng.shuffle(arms)
                        groups.append(((int(delayed), block, op, n, mode), plan, arms))
    rng.shuffle(groups)
    return groups


def lookup(commands, replies):
    while True:
        job = commands.get()
        if job is None:
            return
        batch, bindings = job
        question = commands.get()
        if question is None:
            continue
        if question.links.batch is not batch:
            replies.put(None)
        else:
            replies.put((question, bindings[question.order]))


def compute(inbox, wire, commands, replies):
    while True:
        job = inbox.get()
        if job is None:
            wire.put(None)
            return
        b, links, arm = job
        try:
            q = None
            if arm != "base":
                q = ask(b, links, first=arm=="first", phases=arm=="phase")
            commands.put(q)
            if q is None:
                a = solve(b, links)
            else:
                a = resolve(b, links, q, replies.get(timeout=3))
            hidden = Batch(b.operations, (None,)*len(b.operations))
            blind = project(hidden, a.pairs) if a.status == "ok" else None
            wire.put((b, now(), a, blind, q is not None))
        except BaseException as e:
            wire.put(e)


def receiver(wire, out):
    while True:
        item = wire.get()
        if item is None:
            return
        if isinstance(item, BaseException):
            out.put(item)
            continue
        b, done, answer, blind, asked = item
        accepted = accept(b, answer)
        arrival = now()
        out.put((b, done, arrival, accepted, answer.status, blind, asked))


def execute(service, inbox, out, commands, plan, mode, arm, delayed):
    service.clear()
    start = now()
    b, links, jobs = prepare(plan, mode)
    actual = dict((job[1],job[2]) for job in jobs)
    published = now()
    if arm != "control":
        commands.put((b, actual))
        inbox.put((b, links, arm))
    if delayed:
        left = start+WAIT-now()
        if left > 0:
            time.sleep(left/1e9)
    sent = [0]*len(jobs)
    for job in jobs:
        sent[job[2]] = now()-start
        service.send(job)
    outcome = service.outcomes()
    if arm == "control":
        return tuple(sent), outcome
    response = out.get(timeout=10)
    if isinstance(response, BaseException):
        raise response
    seen, done, arrival, answer, status, blind, asked = response
    check(seen is b and published <= done <= arrival and min(sent)>0)
    result = (answer.pairs, answer.phases, blind) if answer else None
    return (published-start, done-start, arrival-start, tuple(sent), status, result, asked), outcome


def capture(count):
    service = Service()
    inbox, wire, out, commands, replies = (SimpleQueue() for _ in range(5))
    threads = (threading.Thread(target=lookup, args=(commands,replies), daemon=True),
               threading.Thread(target=compute, args=(inbox, wire, commands, replies), daemon=True),
               threading.Thread(target=receiver, args=(wire,out), daemon=True))
    rows = []
    for t in threads:
        t.start()
    try:
        for key, plan, order in recipes(count):
            values = {a:execute(service,inbox,out,commands,plan,key[-1],a,key[0]) for a in order}
            ctrl, outcome = values["control"]
            check(all(x[1] == outcome for x in values.values()))
            rows.append((key, ctrl, {a:p for a,(p, _) in values.items() if a!="control"},
                         order, outcome))
    finally:
        inbox.put(None)
        commands.put(None)
        commands.put(None)
        for t in threads:
            t.join(timeout=3)
        service.db.close()
    return rows


def main():
    from score392d import score
    if sys.argv[1:] == ["--smoke"]:
        print("smoke groups", len(score(capture(1), 1)["rows"]))
        return
    check(sys.argv[1:] == ["--collect"])
    check(all(not (HERE / f).exists() for f in ("seal392d.json", "results392d.json")))
    files = ("PLAN392D.md", "capture392d.py",
             "../../experiments/article2-attack-state-lab-v02/phase_dispatch_question.py", "capture389.py", "capture392.py", "score392d.py",
             "../../experiments/article2-attack-state-lab-v02/phase_demand_use.py",
             "../../experiments/article2-attack-state-lab-v02/phase_joint_dispatch.py")
    for f in files:
        p = HERE / f
        name = p.resolve().relative_to(HERE.parents[1]).as_posix()
        check(p.read_bytes().replace(b"\r\n", b"\n") ==
              subprocess.check_output(["git", "show", "HEAD:"+name], cwd=HERE), f)
    n = 12
    rows = capture(n)
    seal = dict(program=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=HERE,
                                               text=True).strip(), rows=len(rows), blocks=n,
                predictions=digest([r[:4] for r in rows]),
                receivers=digest([r[4] for r in rows]))
    save("seal392d.json", seal)
    print("sealed", len(rows), flush=True)
    for _ in range(600):
        state = subprocess.run(["git", "show", "HEAD:./seal392d.json"], cwd=HERE, capture_output=True)
        if state.returncode == 0:
            check(json.loads(state.stdout) == seal)
            break
        time.sleep(2)
    else:
        raise TimeoutError("seal not committed")
    check(digest([r[:4] for r in rows]) == seal["predictions"] and
          digest([r[4] for r in rows]) == seal["receivers"])
    out = score(rows, n)
    save("results392d.json", dict(seal=seal, **out))
    print("scored", len(rows), len(out["rows"]))


if __name__ == "__main__":
    main()
