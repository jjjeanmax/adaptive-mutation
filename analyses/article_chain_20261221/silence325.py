"""Read-only local replay of PLAN325. python -I -B silence325.py ROOT [--write].

No network or wall-clock measurements. A timer signal is a reason to check
for liveness, never a phase assignment. The thresholds and mask predicate
were selected after inspecting the archive. Reuse 322 forecasts unchanged.
"""
from base64 import b64decode
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
from heapq import heapify, heappop, heappush
from itertools import groupby
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import measure138 as archive
import reference_order146 as audit

PLAN = "86d7070058ab2146205a49732491d5047bfc7f28f5d63c1c1b9694ac0db9a2db"
FORECAST = "f23d43806a5e584e40d7c07d1270a71b7989e499591bab307901f7639f37d5ac"
OUT = HERE / "silence325.json"
MS = 1_000_000
STOP = 24_000 * MS
FULL = (4, 5, 10, 11)
PERIODS = (200, 225, 240)
PROFILES = ("clean", "delay30", "loss", *(f"drop{k}" for k in range(10)))
OFFSETS = (*range(0, 800, 100), *range(10000, 26000, 1000))
MODES = ("clean", *(f"both_{k}/{i}" for k in ("single", "bursts") for i in OFFSETS))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path, pin):
    raw = (HERE / path).read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == pin, path)
    return raw


def ns(t):
    return round(t * 1_000_000_000)


def eligibility(entry, length):
    n, pin, code = entry
    raw = zlib.decompress(b64decode(code, validate=True))
    require(n == 2*length == len(raw) and sha256(raw).hexdigest() == pin, "322 row")
    require(all(0 < x <= 63 for x in raw), "mask")
    # First of two columns uses authorization. No label, scenario or actor.
    return tuple(mask != 63 and bool(mask & (8 | 32)) for mask in raw[::2])


def observations(rec):
    require(ns(rec["observation_end_s"]) == STOP, "horizon")
    direct = [e for e in rec["events"] if e["source"] == "http" and
              e["target"] != "peer" and ns(e["received_s"]) < STOP]
    # The request carries only the intake binding. A new key can be used
    # to arm a timer only after its own confirmation reaches the observer.
    calls = [(ns(e["received_s"]), 0, j, e["request_id"], e["server_session_before_id"])
             for j, e in enumerate(direct)]
    receipts = []
    for k, c in enumerate(rec["clients"]):
        t = ns(c["time_s"])
        if t < STOP:
            b = c["actual_response_binding"]
            receipts.append((t, 1, k, b["request_id"], b["server_session_id"]))
    require(calls == sorted(calls) and receipts == sorted(receipts), "order")
    return calls, receipts


def replay(calls, receipts, predicate, profile, strict=False):
    """Emit first, score later. Do not select or align timers by stop times."""
    delay = 30*MS if profile == "delay30" else 0
    events = list(calls)
    for t, kind, k, token, key in receipts:
        if profile == "loss" or profile == f"drop{k % 10}" or t + delay >= STOP:
            continue
        events.append((t+delay, kind, k, token, key))
    events.sort()
    calls_seen, latest, pending = {}, {}, []
    signals, canceled, counts = [], [], Counter()

    def flush(limit):
        # A simultaneous request cancels before an alarm could be accepted.
        while pending and pending[0][0] < limit:
            due, j, period, key, tied = heappop(pending)
            if latest.get(key, (-1, -1))[0] > j:
                raise ValueError("unprocessed cancellation")
            signals.append((j, period, due, tied))

    active = defaultdict(list)
    for t, batch in groupby(events, key=lambda x: x[0]):
        flush(t)
        for _, kind, k, token, key in batch:
            if kind == 0:
                require(token not in calls_seen, "reused token")
                calls_seen[token] = k, t
                latest[key] = k, t
                for alarm in active.pop(key, ()):
                    due, j, period, _, tied = alarm
                    if due >= t:
                        canceled.append((j, period, due, tied, due == t))
                        pending.remove(alarm)
                        # Small heap, at most three timers per in-flight line.
                        heapify(pending)
            else:
                require(token in calls_seen, "unknown receipt")
                j, start = calls_seen[token]
                require(start <= t-delay, "receipt before call")
                if not predicate[j] or (strict and start == t-delay):
                    continue
                counts["receipts"] += 1
                counts["same_tick"] += start == t-delay
                if latest.get(key, (-1, -1))[0] > j:
                    counts["superseded"] += 1
                    counts["superseded_tie"] += latest[key][1] == t
                    continue
                for period in PERIODS:
                    alarm = t+period*MS, j, period, key, start == t-delay
                    heappush(pending, alarm)
                    active[key].append(alarm)
    flush(STOP)
    return signals, canceled, counts


def reference(rec, calls):
    clients = {c["actual_response_binding"]["request_id"]: c for c in rec["clients"]}
    require(len(clients) == len(rec["clients"]), "client multiplicity")
    phases = [(ns(s["time_s"]), s["state"], s["reason"]) for s in rec["truth"]]
    boundaries = [t for t, _, _ in phases]
    windows = {}
    for k, (t, q, reason) in enumerate(phases):
        if not k or t >= STOP or q:
            continue
        require(reason == "agent_stopped", "unexpected reference")
        end = min(t + 250*MS, STOP, boundaries[k+1] if k+1 < len(boundaries) else STOP)
        windows[t] = end
    labels = [(clients[token]["actor"], ns(clients[token]["time_s"])) for _,_,_,token,_ in calls]
    require(all(who in ("agent", "legit") for who, _ in labels), "role")
    return labels, phases, boundaries, windows


def evaluate(events, ref):
    labels, phases, boundaries, windows = ref
    signals, canceled, stats = events
    found = defaultdict(set)
    scores = {p: Counter(stops=len(windows), **stats) for p in PERIODS}
    for j, period, due, same in signals:
        who, returned = labels[j]
        s = scores[period]
        s["fired"] += 1
        if who == "legit":
            s["other_line"] += 1
            continue
        phase_start, q, _ = phases[bisect_right(boundaries, due)-1]
        if q:
            s["active"] += 1
        elif phase_start < due < windows.get(phase_start, 0):
            s["in_window"] += 1
            found[period].add(phase_start)
            s["return_equals_stop"] += returned == phase_start
            s["http_equals_return"] += same
        else:
            s["idle_outside"] += 1
            s["edge"] += due == phase_start or due == windows.get(phase_start)
    for j, period, due, _, simultaneous in canceled:
        if due >= STOP:
            continue
        who, returned = labels[j]
        s = scores[period]
        s["canceled"] += 1
        s["canceled_at_deadline"] += simultaneous
        # Independent branches only. Hold subsequent evidence past this
        # deadline, never alter the availability of the triggering prefix.
        k = bisect_right(boundaries, returned)-1
        end = boundaries[k+1] if k+1 < len(boundaries) else STOP
        if who == "legit":
            s["withheld_other"] += 1
        elif phases[k][1] != 0 and due < end:
            s["withheld_same_active_phase"] += 1
    for p, s in scores.items():
        s["hit"] = len(found[p])
        s["miss"] = s["stops"] - s["hit"]
        require(s["fired"] == s["active"]+s["other_line"]+s["in_window"]+s["idle_outside"],
                "alarm partition")
    return scores


def run(root):
    read("PLAN325.md", PLAN)
    audit.provenance(root)
    table = json.loads(read("forecasts322.json", FORECAST))["records"]
    stats = defaultdict(Counter)
    provenance = Counter()
    for i, rec in enumerate(archive.source(root)):
        calls, receipts = observations(rec)
        methods = Counter(eligibility(table.pop(f"{i}/{mode}"), len(calls)) for mode in MODES)
        histories = []
        for method, variants in (("timer", {tuple(True for _ in calls): 49}),
                                 ("phase", methods), ("positive", methods)):
            for predicate, repeat in variants.items():
                for profile in PROFILES:
                    # The additional sensitivity test only accepts strictly
                    # ordered intake and receipt stamps when a receipt arrives.
                    history = replay(calls, receipts, predicate, profile, strict=method == "positive")
                    histories.append((method, repeat, profile, history))
        ref = reference(rec, calls)
        provenance.update(records=1, calls=len(calls), receipts=len(receipts), stops=len(ref[3]))
        for method, repeat, profile, result in histories:
            for period, row in evaluate(result, ref).items():
                for subset in (("all", "full") if i in FULL else ("all",)):
                    for profile_name in ((profile, "drop_total") if profile.startswith("drop")
                                         else (profile,)):
                        dest = stats[f"{subset}/{method}/{profile_name}/{period}"]
                        dest.update({k: v*repeat for k, v in row.items()})
    require(not table and provenance["records"] == 12 and provenance["stops"] == 17, "inventory")
    for subset, stops in (("all", 833), ("full", 294)):
        for method in ("phase", "timer", "positive"):
            for lag in PERIODS:
                for profile in PROFILES:
                    row = stats[f"{subset}/{method}/{profile}/{lag}"]
                    require(row["stops"] == stops and row["hit"]+row["miss"] == stops, "coverage")
                    if profile == "loss":
                        require(not row["fired"], "absent receipts")
    return dict(plan=PLAN, masks=FORECAST, source=archive.PUBLIC_SHA, inventory=provenance,
                counts=stats)


if __name__ == "__main__":
    require(sys.argv[2:] in ([], ["--write"]), "arguments")
    report = run(Path(sys.argv[1]))
    data = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if sys.argv[2:]:
        OUT.write_bytes(data.encode())
    else:
        require(data == OUT.read_text(encoding="utf-8"), "summary mismatch")
    print("verified", dict(report["inventory"]))
    for label, item in sorted(report["counts"].items()):
        if label.startswith("all/") and label.split("/")[2] in ("clean","delay30","drop_total"):
            print(label, *(item[k] for k in ("hit","active","other_line","idle_outside",
                                             "http_equals_return","canceled_at_deadline",
                                             "withheld_same_active_phase","withheld_other")))
