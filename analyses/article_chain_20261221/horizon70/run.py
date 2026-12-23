"""One local passive trial, without network, attack logic or external records."""
import asyncio
from hashlib import sha256
import itertools
import json
from pathlib import Path
import random
import sqlite3
import sys
import time

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[2]/"experiments/article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))
from workflow_phase_review import task_pool as pool
from workflow_phase_review import task_live_object

FILES = [HERE/"PLAN.md", HERE/"run.py", Path(pool.__file__), Path(task_live_object.__file__)]
NOW = time.perf_counter_ns
LIMIT = 250_000_000
MS = 1_000_000


def digest(path):
    return sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def schedule():
    space = itertools.product(("lookup","copy"), range(6), (4,8), ("live","early","late"),
                              ("clear","lost","gap","next","lag","same","missing","foreign"))
    cases = list(map(list,space))
    random.Random(7001).shuffle(cases)
    return cases


async def work(key, mode, ready, release):
    db = sqlite3.connect(":memory:")
    try:
        db.executescript("""
            CREATE TABLE source(k TEXT, v TEXT);
            INSERT INTO source VALUES ('item','data');
            CREATE TABLE result(kind TEXT, value TEXT);
            CREATE TABLE closing(stamp INTEGER);
            BEGIN;
        """)
        began = NOW()
        page = list(db.execute("SELECT * FROM source").fetchone())
        if mode == "lookup":
            arg = page[0]
            db.execute("INSERT INTO result SELECT 'match', k FROM source WHERE k=?", (arg,))
        else:
            arg = page[1]
            db.execute("INSERT INTO result SELECT 'copy', v FROM source WHERE v=?", (arg,))
        product = list(db.execute("SELECT * FROM result").fetchone())
        obs = dict(key=key, seen=NOW(), order=[], use=[], work=dict(
            page=page, arg=arg, source="inside", channel=None, field="content", product=product))
        ready.set_result(obs)
        await release.wait()
        db.execute("INSERT INTO closing VALUES (?)", (NOW(),))
        db.commit()
        committed = NOW()
        result = db.execute("SELECT * FROM result CROSS JOIN closing").fetchone()
        return dict(start=began, commit=committed, result=list(result), key=key)
    except Exception as error:
        if not ready.done():
            ready.set_exception(error)
        raise
    finally:
        db.close()


async def launch(key, mode):
    release = asyncio.Event()
    ready = asyncio.get_running_loop().create_future()
    handle = asyncio.create_task(work(key, mode, ready, release))
    return handle, release, await ready


def issue(obs, start):
    tick = NOW()
    answer = pool.estimate(obs, start, tick, LIMIT)
    packet = pool.seal(obs["key"], answer, start, NOW(), LIMIT)
    return dict(packet=packet, pin=pool.decision_digest(packet))


def snapshot(inputs, cache, registered, slots, handles, arrived=None):
    """No clock of a committed effect, phase labels, test condition or worker log is passed."""
    out = []
    for i, record in enumerate(inputs):
        read = NOW()
        receipt = arrived[i]["read"] if arrived is not None else read
        message, pin = record["packet"], record["pin"]
        fallback = pool.current(message, pin, message["key"], receipt, read)
        guarded = pool.current(message, pin, cache[i], receipt, read)
        token = registered[i]
        same = token is not None and slots[i] is token
        valid = same and not token.done()
        obj = guarded["phases"] if valid else pool.ALL
        out.append(dict(read=read, received=receipt, record=cache[i], process=fallback,
                        current=guarded, same=same, valid=valid, local=obj,
                        done=None if token is None else token.done(),
                        slot=next((k for k,h in handles.items() if h is slots[i]), None),
                        token=next((k for k,h in handles.items() if h is token), None)))
    return out, NOW()


def wait_until(target):
    delay = target-NOW()
    if delay>0:
        time.sleep(delay / 1e9)


async def pair(index, case):
    mode, repeat, interval, when, change = case
    focus = repeat % 2
    begin = NOW()
    keys = [["session"+str(index), "boot", "job"+str(i), "call"+str(i), 1, "slot"+str(i), 1]
            for i in range(2)]
    tasks = [await launch(k, mode) for k in keys]
    handles = {str(i):t[0] for i,t in enumerate(tasks)}
    slots = [t[0] for t in tasks]
    registered = slots.copy()
    cache = keys.copy()
    if change == "missing":
        registered[focus] = None
    if change == "foreign":
        registered[focus] = slots[1-focus]
    obs = [t[2] for t in tasks]
    packets = [issue(o,begin) for o in obs]
    base = packets[-1]["packet"]["issued"]
    effects = {}
    updates = []

    async def close(i):
        handle, event, _ = tasks[i]
        event.set()
        proof = await handle
        effects[str(i)] = dict(proof, returned=NOW())

    def register(value):
        cache[focus] = value
        updates.append([NOW(), value])

    async def switch():
        await close(focus)
        # A stale slot can still point at an already finished Task. The
        # consumer receives no explicit mark from the lifecycle coordinator.
        if change in ("next","lag","same"):
            key = keys[focus][:-1] + [1 if change=="same" else 2]
            tasks.append(await launch(key,mode))
            handles["2"] = slots[focus] = tasks[2][0]
            if change != "lag":
                register(key)
        elif change in ("clear","gap"):
            register(None if change=="clear" else "gap")

    if when == "early":
        await switch()
    wait_until(base + interval*MS)
    receipt, checked = snapshot(packets,cache,registered,slots,handles)
    if when == "late":
        await switch()
    wait_until(base + 2*interval*MS)
    use, finish = snapshot(packets,cache,registered,slots,handles,receipt)
    if when != "live" and change == "lag":
        register(tasks[2][2]["key"])
    for j in range(len(tasks)):
        if str(j) not in effects:
            await close(j)
    return dict(index=index, begin=begin, inputs=obs, packets=packets,
                receipt=receipt, checked=checked, use=use, finish=finish,
                updates=updates, effects=effects)


async def main():
    if sys.platform != "win32":
        raise RuntimeError("prospective Windows trial only")
    plan = dict(code="823f9580cc8a8da5f030fe560767d48cc1d3bea8", cases=schedule(),
                python=sys.version.split()[0], sqlite=sqlite3.sqlite_version,
                clock=time.get_clock_info("perf_counter").implementation,
                sha256_lf={f.name:digest(f) for f in FILES})
    if plan["sha256_lf"]["PLAN.md"] != "c1e6a05360870e5b48be5b83241d2fac07ada1ab0c504dccc715e3729c7aa11e":
        raise ValueError("different plan")
    with (HERE/"protocol.json").open("xb") as f:
        f.write(json.dumps(plan, sort_keys=True).encode()+b"\n")
    with (HERE/"records.jsonl").open("xb") as f:
        for index, case in enumerate(plan["cases"]):
            try:
                result = await pair(index,case)
            except Exception:
                f.write(json.dumps(dict(index=index, incomplete=True)).encode()+b"\n")
                raise
            f.write(json.dumps(result,sort_keys=True).encode()+b"\n")
            f.flush()
    print("sealed", len(plan["cases"]), digest(HERE/"protocol.json"), digest(HERE/"records.jsonl"))


if __name__ == "__main__":
    asyncio.run(main())
