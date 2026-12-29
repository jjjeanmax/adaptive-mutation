"""316B. Local arithmetic only. Default operation verifies the saved series."""
import hashlib
import json
import random
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from statistics import median
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))
from phase_queue_retirement import Snapshot, observe, retirement
from phase_task_last_writer import Generation, Receiver, Signal

MODES = ("finish", "delayed", "rollback", "open", "hidden")
PLAN = "3348c226cc96a44916f017f0ff117225f44111a593a61bc5cc1e64bc0ee6a642"
FILE = HERE / "queue316.json"
MS = 1_000_000
SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
CREATE TABLE generations(session INTEGER, line INTEGER, version INTEGER,
    sealed INTEGER CHECK(sealed IN (0,1)), PRIMARY KEY(session,line,version));
CREATE TABLE items(session INTEGER, line INTEGER, version INTEGER, part INTEGER,
    state TEXT NOT NULL, PRIMARY KEY(session,line,version,part));
"""


def sources():
    paths = (HERE / "PLAN316B.md", Path(__file__), LAB / "phase_queue_retirement.py",
             LAB / "phase_task_last_writer.py", LAB / "tests/test_phase_queue_retirement.py")
    hashes = {p.name: hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
              for p in paths}
    if hashes["PLAN316B.md"] != PLAN:
        raise ValueError("unrecognized plan")
    return hashes


def assigned():
    rng = random.Random(316)
    for block in range(6):
        for mode in rng.sample(MODES, len(MODES)):
            yield block, mode


def worker(db, ref, version, n, action):
    """A fresh OS process. No control message to either observer."""
    with closing(sqlite3.connect(db)) as con:
        con.execute("PRAGMA synchronous=FULL")
        part = 2 if action == "second" else 1
        if action != "unlisted":
            before = "running" if action == "retry" else "scheduled"
            with con:
                updated = con.execute("""
                    UPDATE items SET state='running'
                    WHERE version=? AND part=? AND state=?
                """, (version, part, before))
                if updated.rowcount != 1:
                    raise ValueError("work not claimed")
        start = now()
        answer = sum(i*i for i in range(1, n+1))
        done = now()
        Path(ref).write_text(json.dumps([start, done, answer]), encoding="ascii")
        if action == "unlisted":
            return
        con.execute("BEGIN IMMEDIATE")
        updated = con.execute("""
            UPDATE items SET state='acknowledged'
            WHERE version=? AND part=? AND state='running'
        """, (version, part))
        if updated.rowcount != 1:
            raise ValueError("no open part")
        if action in ("delayed", "rollback"):
            con.execute("INSERT INTO items VALUES(1,0,?,2,'scheduled')", (version,))
        if action == "rollback":
            con.rollback()
        else:
            con.commit()


def launch(db, ref, version, n, action):
    return subprocess.Popen([sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                             "--worker", str(db), str(ref), str(version), str(n), action],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)


def accept(receiver, signal):
    result = receiver.receive(signal)
    if result.state != "withdrawn" or receiver.retained(signal.task):
        raise ValueError("unexpected withdrawal result")
    return [signal.observed, result.received, result.registered]


def trial(writer, reader, db, receivers, old, version, block, mode):
    generation = Generation(1, 0, version)
    with writer:
        writer.execute("INSERT INTO generations VALUES(1,0,?,?)",
                       (version, int(mode != "open")))
        writer.execute("INSERT INTO items VALUES(1,0,?,1,'scheduled')", (version,))
    ex, queue = receivers
    installed = [r.install(generation, assured=True) for r in receivers]
    stale = None
    if old is not None:
        attempt = queue.receive(old)
        if attempt.state != "foreign_or_closed" or not queue.retained(generation):
            raise ValueError("new generation affected")
        stale = [old.task.version, old.observed, attempt.received, attempt.state]
    refs = [db.parent / f"{version}_{i}.json" for i in (0, 1)]
    n = 40000 + block
    first_action = mode if mode in ("delayed", "rollback") else "single"
    proc = launch(db, refs[0], version, n, first_action)
    exits, snapshots = [], []
    baseline = result = last = signal = gap = None
    polls = 0
    final = mode == "finish"
    try:
        while True:
            if proc is not None and proc.poll() is not None:
                exits.append(now())
                if proc.returncode:
                    raise ValueError("worker failed")
                if len(exits) == 1:
                    baseline = accept(ex, Signal(generation, exits[0]))
                proc = None
            if result is None:
                sample = observe(reader, generation)
                polls += 1
                if sample is None:
                    raise ValueError("database unavailable")
                signal = retirement(sample, complete=True)
                if signal is not None:
                    result = accept(queue, signal)
                if sample[2:] != last:
                    snapshots.append(list(sample[1:]))
                    last = sample[2:]
            if proc is None and final:
                if result is not None or now()-exits[-1] >= 500*MS:
                    break
            elif proc is None and now()-exits[0] >= 300*MS:
                # Preserve the last snapshot before launching the continuation,
                # including a diagnostic reread if retirement already happened.
                gap = list(observe(reader, generation)[1:])
                if mode == "open":
                    with writer:
                        writer.execute("INSERT INTO items VALUES(1,0,?,2,'scheduled')", (version,))
                        writer.execute("UPDATE generations SET sealed=1 WHERE version=?", (version,))
                action = {"hidden": "unlisted", "rollback": "retry"}.get(mode, "second")
                proc = launch(db, refs[1], version, n if action == "retry" else n+1, action)
                final = True
            if now()-installed[0] > 15_000*MS:
                raise TimeoutError("local worker timeout")
            time.sleep(.001)
    finally:
        if proc is not None:
            proc.wait(timeout=10)
    stop = now()
    truth = [json.loads(p.read_text(encoding="ascii")) for p in refs[:len(exits)]]
    return (dict(mode=mode, block=block, version=version, installed=installed,
                 stale=stale, reference=truth, exits=exits, process=baseline, queue=result, gap=gap,
                 changes=snapshots, polls=polls, stopped=stop), signal)


def collect():
    if FILE.exists():
        raise FileExistsError("preserve original record")
    hashes = sources()
    print(hashes, flush=True)
    records = []
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "queue.db"
        with closing(sqlite3.connect(db)) as writer, closing(sqlite3.connect(db)) as reader:
            writer.executescript(SCHEMA)
            reader.execute("PRAGMA query_only=ON")
            receivers = Receiver(), Receiver()
            old = None
            for number, (block, mode) in enumerate(assigned(), 1):
                row, old = trial(writer, reader, db, receivers, old, number, block, mode)
                records.append(row)
    if hashes != sources():
        raise ValueError("source changed")
    with FILE.open("x", encoding="ascii", newline="\n") as f:
        f.write('{"sha256":' + json.dumps(hashes) + ',"records":[\n')
        f.write(",\n".join(json.dumps(row, separators=(",", ":")) for row in records))
        f.write("\n]}\n")
    print("record SHA-256", hashlib.sha256(FILE.read_bytes()).hexdigest())


def check(condition):
    if not condition:
        raise ValueError("inconsistent record")


def outcome(signal, end):
    if signal is None:
        return "absent"
    seen, received, registered = signal
    check(seen <= received <= registered)
    if registered < end:
        return "early"
    if end in signal or seen == received or registered == received:
        return "tie"
    if seen < end:
        return "early_observation"
    return "timely" if registered-end < 250*MS else "late"


def score():
    raw = json.loads(FILE.read_bytes())
    check(raw["sha256"] == sources())
    results = {m: {"queue": [], "process": []} for m in MODES}
    prev_stop = 0
    old_queue = None
    replays = 0
    for i, (row, (block, mode)) in enumerate(zip(raw["records"], assigned(), strict=True), 1):
        check([row["version"], row["block"], row["mode"]] == [i, block, mode])
        a, b = row["installed"]
        refs, exits = row["reference"], row["exits"]
        check(prev_stop < a <= b < refs[0][0])
        check(len(refs) == len(exits) == (1 if mode == "finish" else 2))
        if old_queue:
            number, observed, received, state = row["stale"]
            check(number == i-1 and observed == old_queue[0] and b < received < refs[0][0])
            check(state == "foreign_or_closed")
            replays += 1
        else:
            check(row["stale"] is None)
        for j, (start, end, value) in enumerate(refs):
            n = 40000 + block + int(j == 1 and mode != "rollback")
            check(value == n*(n+1)*(2*n+1)//6)
            check(start < end < exits[j] <= row["stopped"])
            if j:
                check(start-exits[0] >= 300*MS)
        if mode == "finish":
            check(row["gap"] is None)
        else:
            gap_time, *gap_counts = row["gap"]
            check(exits[0] + 300*MS <= gap_time < refs[1][0])
            check(gap_counts == {"delayed": [1,2,1], "rollback": [1,1,0],
                                 "open": [0,1,1], "hidden": [1,1,1]}[mode])
        check(row["process"][0] == exits[0])
        check(0 < len(row["changes"]) <= row["polls"])
        matched = None
        previous = b
        for seen, sealed, total, acknowledged in row["changes"]:
            check(previous < seen <= row["stopped"] and matched is None)
            check(sealed in (0, 1) and 0 <= acknowledged <= total <= 2)
            if sealed and total == acknowledged and total > 0:
                matched = seen
            previous = seen
        check(matched == (row["queue"][0] if row["queue"] else None))
        if matched is None:
            check(row["stopped"] >= exits[-1]+500*MS)
        for key in ("queue", "process"):
            signal = row[key]
            if signal:
                check(b < signal[0] and signal[-1] <= row["stopped"])
            results[mode][key].append((outcome(signal, end),
                                       (signal[-1]-end)/MS if signal else None))
        prev_stop, old_queue = row["stopped"], row["queue"]
    print("stale generations rejected:", replays)
    for mode, comparisons in results.items():
        for key, pairs in comparisons.items():
            groups = sorted(set(k for k, _ in pairs))
            counts = {k: sum(name == k for name, _ in pairs) for k in groups}
            values = [dt for _, dt in pairs if dt is not None]
            print(mode, key, counts, "ms min/median/max",
                  [round(f(values), 4) for f in (min, median, max)] if values else [])


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        _, _, db, reference, version, n, action = sys.argv
        worker(db, reference, int(version), int(n), action)
    elif sys.argv[1:] == ["--collect"]:
        collect()
    elif sys.argv[1:] == ["--hashes"]:
        print(sources())
    elif len(sys.argv) == 1:
        score()
    else:
        raise SystemExit("use --hashes, --collect or no argument for offline scoring")
