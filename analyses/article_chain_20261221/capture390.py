"""Matched in-process delivery with a real task context, no files for raw rows."""
import asyncio
from contextvars import ContextVar
from itertools import product
import json
from pathlib import Path
from random import Random
import subprocess
import sys
import time
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture389 import (scenarios, revise, check, save, digest, setup, service, INTRO, TICKET)
from phase_demand_context import (Route, Ledger, Switch, Accumulator, current,
                                  instant, fixed_only, reachable)

ROUTE = ContextVar("route")
LEDGER = ContextVar("ledger")
STORE = ContextVar("store")
ARMS = (None, instant, fixed_only, reachable)
TIMES = [("stable", "none")] + list(product(("prior", "queued", "late"),
                                             ("route", "map", "both")))


def cases(n):
    rng = Random(3902026)
    items = []
    for case in scenarios(n):
        base, _, _, _, _, _, _, _ = case
        if base[3] != "stable":
            continue
        for layout, route, ledger, (moment, change) in product(
                ("opposite", "equal"), ("bound", "switch"), ("bound", "append"), TIMES):
            key = (layout, route, ledger, moment, change, base[4])
            items.append((key, case, rng.sample(range(4), 4)))
    rng.shuffle(items)
    return items


def register(case, layout, token):
    base, _, entries, replies, _, a, b, _ = case
    routes = tuple(Route(token, tuple((w, p, active) for w, p, _, active in e))
                   for e in (entries, revise(entries, a, b)))
    links = [frozenset(e[2]) for e in entries]
    if layout == "equal":
        # Equal cardinality both ways. Neither non-reply can be in the reply domain.
        used = set(replies).union(*links)
        rng = Random("390:" + str(base[:-1]))
        for i in (a, b):
            if base[5]:
                links[i] = frozenset(replies)
            else:
                pool = set()
                while len(pool) < 2:
                    value = rng.randrange(100, 100000)
                    if value not in used:
                        pool.add(value)
                        used.add(value)
                links[i] = frozenset(pool)
    return routes, Ledger(token, tuple(links))


def edit(change, alternate, replies, spare):
    if change in ("route", "both"):
        handle = ROUTE.get()
        if type(handle) is Switch:
            handle.select(1)
        else:
            ROUTE.set(alternate)
        check(current(ROUTE.get()) is alternate)
    if change in ("map", "both"):
        handle = LEDGER.get()
        updated = handle if type(handle) is Accumulator else Accumulator(handle)
        for i, neighbour in product(range(3), replies):
            updated.add(i, neighbour)
        if updated is not handle:
            LEDGER.set(updated.current)
            STORE.set(spare)
        STORE.get().executemany("INSERT OR IGNORE INTO links VALUES(?,?,1)",
                                product(range(3), replies))
        check(all(set(replies) <= s for s in current(LEDGER.get()).links))


async def worker(token, budget, replies, request, work, method, sent, deliver):
    start = now()
    prediction = None
    if method:
        prediction = method(ROUTE.get(), LEDGER.get(), token, budget, replies)
    ready = now()
    loaded = sum((x*x+1) % 97 for x in range(work))
    get = now()
    item = request()
    sent.set()
    await deliver.wait()
    # Read what this consumer actually retained, not the parent's latest value.
    entries = current(ROUTE.get()).entries
    db = STORE.get()
    col = replies.index(item)
    candidates = [(p[col], i) for i, (_, p, active) in enumerate(entries) if active]
    priority, chosen = max(candidates)
    check(sum(v == priority for v, _ in candidates) == 1)
    db.execute("DELETE FROM journal")
    db.execute("""INSERT INTO links VALUES(?,?,1)
                  ON CONFLICT(worker,neighbour) DO UPDATE SET seen=seen+1""", (chosen, item))
    effect, = db.execute("SELECT * FROM journal").fetchall()
    return (start, ready, get, prediction), effect, loaded


async def execute(db, spare, key, case, arm):
    layout, route, ledger, moment, change, work = key
    _, budget, _, replies, answer, _, _, _ = case
    db.executescript("DELETE FROM links; DELETE FROM journal; DELETE FROM requests;")
    spare.executescript("DELETE FROM links; DELETE FROM journal;")
    service(db, INTRO, 2)
    sent, deliver = asyncio.Event(), asyncio.Event()
    def request():
        return service(db, TICKET, replies[answer])
    token = object()
    routes, initial = register(case, layout, token)
    for store in (db, spare):
        store.executemany("INSERT INTO links VALUES(?,?,1)",
                          [(i, num) for i, links in enumerate(initial.links) for num in links])
    reg = now()
    check(sum(w for w, _, enabled in routes[0].entries if enabled) >= budget)
    rt = ROUTE.set(Switch(*routes) if route == "switch" else routes[0])
    mt = LEDGER.set(Accumulator(initial) if ledger == "append" else initial)
    st = STORE.set(db)
    try:
        if moment == "prior":
            edit(change, routes[1], replies, spare)
        job = asyncio.create_task(worker(token, budget, replies, request,
                                         work, ARMS[arm], sent, deliver))
        if moment == "queued":
            edit(change, routes[1], replies, spare)
        if moment == "late":
            # Signal on worker failure as well. A broken implementation must not hang.
            job.add_done_callback(lambda _: sent.set())
            await sent.wait()
            if job.done():
                await job
                raise RuntimeError("consumer finished before application was enabled")
            edit(change, routes[1], replies, spare)
        deliver.set()
        (start, ready, get, vote), effect, loaded = await job
        req = db.execute("SELECT message,code,reply FROM requests ORDER BY seq").fetchall()
        check(req == [(INTRO, 200, 2), (TICKET, 200, replies[answer])])
        check(reg <= start <= ready <= get)
        target = max((p[answer], i) for i, (_, p, active)
                     in enumerate(current(ROUTE.get()).entries) if active)[1]
        return (vote, ready-reg, ready-start, get-reg, get-start), (effect, target), loaded
    finally:
        STORE.reset(st)
        LEDGER.reset(mt)
        ROUTE.reset(rt)


async def capture(n):
    db = setup()
    spare = setup()
    rows = []
    try:
        for key, case, order in cases(n):
            measured = {a: await execute(db, spare, key, case, a) for a in order}
            base = measured[0]
            check(all(m[1:] == base[1:] for m in measured.values()))
            rows.append(((key, case[0]), tuple(measured[a][0] for a in range(4)), order, base[1]))
    finally:
        spare.close()
        db.close()
    return rows


def main():
    from score390 import score
    if sys.argv[1:] == ["--smoke"]:
        print("smoke groups", len(score(asyncio.run(capture(1)), 1)["rows"]))
        return
    check(sys.argv[1:] == ["--collect"])
    check(all(not (HERE / f).exists() for f in ("seal390.json", "results390.json")))
    files = ("PLAN390.md", "capture389.py", "capture390.py", "score390.py",
             "../../experiments/article2-attack-state-lab-v02/phase_demand_use.py",
             "../../experiments/article2-attack-state-lab-v02/phase_demand_context.py")
    for f in files:
        p = HERE / f
        name = p.resolve().relative_to(HERE.parents[1]).as_posix()
        check(p.read_bytes().replace(b"\r\n", b"\n") ==
              subprocess.check_output(["git", "show", "HEAD:"+name], cwd=HERE), f)
    n = 4
    rows = asyncio.run(capture(n))
    seal = dict(program=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=HERE,
                                               text=True).strip(), rows=len(rows), blocks=n,
                predictions=digest([r[:3] for r in rows]),
                receivers=digest([r[3] for r in rows]))
    save("seal390.json", seal)
    print("sealed", len(rows), flush=True)
    for _ in range(600):
        state = subprocess.run(["git", "show", "HEAD:./seal390.json"], cwd=HERE, capture_output=True)
        if state.returncode == 0:
            check(json.loads(state.stdout) == seal)
            break
        time.sleep(2)
    else:
        raise TimeoutError("seal not committed")
    check(digest([r[:3] for r in rows]) == seal["predictions"] and
          digest([r[3] for r in rows]) == seal["receivers"])
    out = score(rows, n)
    save("results390.json", dict(seal=seal, **out))
    print("scored", len(rows), len(out["rows"]))


if __name__ == "__main__":
    main()
