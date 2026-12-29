"""Local in-memory admission watch experiment. Default action is offline verification."""
from pathlib import Path
import argparse
import hashlib
import io
import json
import statistics
import sys
import threading
import time
from queue import Queue
from concurrent.futures import ThreadPoolExecutor

HERE = Path(__file__).resolve().parent
DEST = HERE / "local314t.json"
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
ROLES = ("early", "neighbor", "continuing", "short_delay", "late_return", "unavailable", "late_poll")
REPEATS = 24
MS = 1_000_000
WAIT, LIMIT = 200 * MS, 250 * MS


def check(ok, condition):
    if not ok:
        raise ValueError(condition)


def until(deadline, now):
    while (remaining := deadline - now()) > 0:
        time.sleep(remaining / 1e9)


def payload(index, role, number):
    return f"{index}/{role}/{number}/".encode() * 512


def trial(index, pool, Watch, now):
    entry = threading.Barrier(len(ROLES), timeout=10)
    rows = {role: {} for role in ROLES}

    def run(role, row, watch, queue):
        def read(number):
            token = watch.admit()
            start = now()
            data = io.BytesIO(payload(index, role, number)).read()
            complete = now()
            row[f"read{number}"] = [start, complete, hashlib.sha256(data).hexdigest()]
            return token, complete, data

        entry.wait()
        token, complete, data = read(1)
        queue.put((token, complete), timeout=5)
        if role in ("early", "continuing"):
            # Same job has a remaining second read and independent final checksum.
            until(complete + (80 if role == "early" else 300) * MS, now)
            _, _, suffix = read(2)
            data += suffix
        row["output"] = hashlib.sha256(data).hexdigest()
        row["end"] = now()

    def receive(role, row, watch, queue):
        token, complete = queue.get(timeout=10)
        delay = {"late_return": 65, "short_delay": 20}.get(role, 0)
        until(complete + delay * MS, now)
        due = row["due"] = watch.received(token, complete)
        target = due if due is not None else complete + WAIT
        until(target - 30 * MS, now)
        row["before"] = watch.poll(token, available=True)
        until(complete + 260 * MS if role == "late_poll" else target + MS, now)
        row["available"] = role != "unavailable"
        row["mark"] = watch.poll(token, available=row["available"])
        row["seen"] = watch.current()
        row["again"] = watch.poll(token, available=True)
        until(complete + 261 * MS, now)
        row["expired"] = watch.current()

    def line(role):
        row = rows[role]
        stamps = row["clock"] = []

        def stamp():
            value = now()
            stamps.append(value)
            return value

        watch = Watch(clock=stamp)
        queue = Queue(maxsize=1)
        return (pool.submit(run, role, row, watch, queue),
                pool.submit(receive, role, row, watch, queue))

    jobs = [line(role) for role in ROLES]
    for a, b in jobs:
        a.result(timeout=12)
        b.result(timeout=12)
    return rows


def signature(path):
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def collect():
    sys.path.insert(0, str(LAB))
    from phase_admission_watch import AdmissionWatch, WAIT as delay, EXPIRY
    check((delay, EXPIRY) == (WAIT, LIMIT), "watch settings")
    start = time.perf_counter_ns()

    def now():
        return time.perf_counter_ns() - start

    with ThreadPoolExecutor(max_workers=2 * len(ROLES)) as pool:
        rows = [trial(i, pool, AdmissionWatch, now) for i in range(REPEATS)]
    return dict(observer_sha256=signature(LAB / "phase_admission_watch.py"),
                plan_sha256=signature(HERE / "PLAN314T.md"), rows=rows)


def verify(record):
    rows = record["rows"]
    check(len(rows) == REPEATS, "rounds")
    stats = {}
    for role in ROLES:
        counts = dict(mark=0, while_active=0, after_end=0, no_timer=0)
        elapsed, lags, gaps = [], [], []
        for i, batch in enumerate(rows):
            check(set(batch) == set(ROLES), "roles")
            row = batch[role]
            clocks = row["clock"].copy()
            check(clocks == sorted(clocks), "monotonic")
            start, observed, digest = row["read1"]
            data = payload(i, role, 1)
            check(digest == hashlib.sha256(data).hexdigest(), "first read")
            admission = clocks.pop(0)
            check(0 <= admission <= start <= observed <= row["end"], "first receipt")
            if role in ("early", "continuing"):
                s2, f2, d2 = row["read2"]
                data2 = payload(i, role, 2)
                check(hashlib.sha256(data2).hexdigest() == d2, "second read")
                data += data2
                next_admission = clocks.pop(1 if role == "early" else -1)
                check(observed <= next_admission <= s2 <= f2 <= row["end"], "next read")
                gaps.append((next_admission - observed) / MS)
            check(row["output"] == hashlib.sha256(data).hexdigest(), "job outcome")
            processed, pre, poll, view, repeat, expiry = clocks
            limit = observed + LIMIT
            lags.append((processed - observed) / MS)
            check(observed <= processed and expiry >= limit, "age")
            due = processed + WAIT if processed + WAIT < limit else None
            check(row["due"] == due, "due time")
            counts["no_timer"] += int(due is None)
            check((due is None) == (role == "late_return"), "timer conditions")
            check(pre < (due or observed + WAIT) <= poll, "poll window")
            check(row["before"] is None and row["again"] is None and row["expired"] is None,
                  "early, duplicate or expired mark")
            if role == "early":
                check(processed < next_admission < pre, "early replacement")
                other = batch["neighbor"]
                check(other["read1"][1] < next_admission < other["clock"][3], "paired windows")
            if role == "continuing":
                check(poll < limit < next_admission, "ongoing job")
            check(row["available"] == (role != "unavailable"), "availability")
            check((poll >= limit) == (role == "late_poll"), "poll delay")
            allowed = (due is not None and poll < limit and role != "early" and row["available"])
            mark = poll if allowed else None
            check(row["mark"] == mark and row["seen"] == (mark if view < limit else None),
                  "pause registration")
            if mark is not None:
                elapsed.append((mark - observed) / MS)
                counts["mark"] += 1
                counts["while_active" if mark < row["end"] else "after_end"] += 1
        for label, series in (("mark_ms", elapsed), ("delivery_ms", lags), ("new_call_ms", gaps)):
            if series:
                counts[label] = [round(x, 4) for x in (min(series), statistics.median(series), max(series))]
        stats[role] = counts
    return stats


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--collect", action="store_true")
    args = parser.parse_args()
    if args.collect:
        check(not DEST.exists(), "preserve existing capture")
        record = collect()
        record["summary"] = verify(record)
        with DEST.open("x", encoding="utf-8") as file:
            json.dump(record, file, separators=(",", ":"), sort_keys=True)
    record = json.loads(DEST.read_bytes())
    summary = verify(record)
    check(record["summary"] == summary, "saved summary")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
