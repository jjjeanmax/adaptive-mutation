"""Read-only validation of both 322 forecasts. python -I -B verify322.py ROOT.

Do not import the 322 adapter or its ingress wrapper. Rebuild a chronological
feed and authorization bookkeeping. Share the pinned 297 inference kernel.
The original event order is an archive convention, not a sensor at dispatch.
"""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sys
import zlib

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path[:0] = [str(HERE), str(LAB), str(HERE.parents[1] / ".venv" / "local297")]
from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG, OPEN, handler
from phase_request_opening_scope import Change
from phase_request_outcome_history import Note
import phase_request_dense as dense
import format262
import measure138 as archive
import reference_order146 as audit
import verify311t as prior
from score138 import reference

SEAL = "f23d43806a5e584e40d7c07d1270a71b7989e499591bab307901f7639f37d5ac"
FULL = (4, 5, 10, 11)
SHIFTS = (*range(0, 800, 100), *range(10000, 26000, 1000))
MODES = ("clean", *(f"both_{name}/{k}" for name in ("single", "bursts") for k in SHIFTS))


def check(ok, where):
    if not ok:
        raise ValueError(where)


def read(path, pin):
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    check(sha256(raw).hexdigest() == pin, path.name)
    return raw


def mask_draws(i, mode):
    kind, _, offset = mode.partition("/")
    seed = i + int(offset or 0) + 138000
    if kind == "both_bursts":
        rng = Random(seed + 200)
        lost = rng.random() < 0.1
        while True:
            yield lost
            if rng.random() < (0.2 if lost else 1/45):
                lost = not lost
    else:
        rng = Random(seed + 100)
        while True:
            yield kind == "both_single" and rng.random() < 0.1


def stamp(value):
    return round(value * 1_000_000_000)


def identity(event):
    return tuple(event[k] for k in ("request_id", "server_session_before_id", "target_scope_id"))


def feed(rec, counts):
    """Emit the observation prefix first. Matching outcomes are yielded second."""
    receipts = iter(rec["clients"])
    client = next(receipts, None)
    changes = iter(rec["mutations"])
    mutation = next(changes, None)
    changed = None
    local = {}
    finished = {}
    prior = {}
    aux = {}
    peers = {}
    last = -1
    for event in rec["events"]:
        at = stamp(event["received_s"])
        check(at >= last, "journal order")
        last = at
        if at >= 24_000_000_000:
            break
        check(event["session_binding_status"] == "actual_server_request_session", "binding")
        token, key, target = identity(event)
        if event["source"] in ("auth", "flow"):
            check(token not in aux, "repeated auxiliary event")
            aux[token] = event
            continue
        check(event["source"] == "http" and target == event["target"], "source")
        if target == "peer":
            check(token not in peers, "duplicate peer")
            peers[token] = event
            continue

        verb, path = event["method"], event["path"]
        kind = handler(verb, path)
        check((kind == OPEN) == (verb == "POST" and path == "/session"), "route")
        site = local.setdefault(target, len(local))
        check(token not in finished, "repeated call")
        batch = []
        while client is not None and stamp(client["time_s"]) < at:
            b = client["actual_response_binding"]
            t = stamp(client["time_s"])
            check(b["request_id"] in finished and
                  finished[b["request_id"]] <= t < at, "future receipt")
            batch.append(Note(b["request_id"], b["prior_session_id"], b["server_session_id"],
                              t, t, 200 <= client["status"] < 300))
            client = next(receipts, None)
        receipts_now = tuple(Seen(x.token, x.after, x.received) for x in batch)
        notice = None
        if mutation and stamp(mutation["received_s"]) < at:
            notice = stamp(mutation["completed_s"]), stamp(mutation["received_s"])
            check(notice[0] <= notice[1] < at, "future change")
            changed = mutation["from"], notice
            mutation = next(changes, None)
        change = None
        if changed and changed[0] in local:
            change = Change(local[changed[0]], *changed[1])
        if key in prior:
            earlier, opened = prior[key]
            if earlier == at:
                counts["tied_on_key"] += 1
                counts["tied_after_open"] += opened
        if finished and finished[next(reversed(finished))] == at:
            counts["adjacent_ties"] += 1
        yield at, Call(token, key, verb, site, kind), receipts_now, tuple(batch), notice, change

        # No field of the current HTTP outcome is read for an opening.
        signal = aux.pop(token, None)
        if signal is not None:
            check(identity(signal) == identity(event) and stamp(signal["received_s"]) <= at,
                  "auxiliary identity or time")
        if kind == OPEN:
            if signal is None:
                after, completion = key, None
                counts["missing_auth"] += 1
            else:
                check(signal["source"] == "auth", "wrong auxiliary")
                grant = signal["success"]
                after = signal["server_session_after_id"]
                check(type(grant) is bool and grant == (after != key), "grant")
                completion = Result(token, after, None, False), grant, None
                counts["granted" if grant else "denied"] += 1
        else:
            joined = False
            if signal is not None:
                check(signal["source"] == "flow", "not a flow")
                remote = peers.pop(signal["downstream_request_id"])
                check(stamp(remote["received_s"]) <= stamp(signal["received_s"]) and
                      remote["method"] == verb and signal["bytes"] == remote["bytes"], "peer")
                joined = 200 <= remote["status"] < 300
            after = event["server_session_after_id"]
            check(after == key, "unexpected rotation")
            completion = Result(token, after, event["status"], joined), None, event["bytes"]
        prior[after] = at, kind == OPEN
        finished[token] = at
        yield completion


class Line:
    """Independent model driver. A lost opening retires its alias for this epoch."""
    def __init__(self, schema, rules):
        self.kernel = dense.Incremental(schema, rules)
        self.live = {}
        self.damaged = False

    def issue(self, at, q, receipts, notes, notice, change):
        if self.damaged and q.before not in self.live:
            return 63
        out = self.kernel.continuation(at, q, receipts, notes=notes, notice=notice,
                                       change=change, proof=self.live.get(q.before))
        check(not self.kernel.broken, "prediction failed")
        return out.joint

    def finish(self, q, outcome):
        if self.damaged and q.before not in self.live:
            return False
        if outcome is None:
            self.kernel.close(Result(q.token, q.before, None, False))
            self.damaged = True
            self.live.pop(q.before, None)
            check(not self.kernel.broken, "lost close")
            return False
        r, grant, size = outcome
        mark = self.kernel.close(r, grant, size=size, access_source=grant is not None)
        check(not self.kernel.broken, "close")
        if q.before != r.after:
            check(mark is not None and grant is True, "missing proof")
            self.live.pop(q.before, None)
            self.live[r.after] = mark
        else:
            self.live.setdefault(q.before, None)
        return True

def replay(rec, i, mode, schema, rules, stats, timing):
    with_auth, without = Line(schema, rules), Line(schema, rules)
    history = feed(rec, timing)
    draws = mask_draws(i, mode)
    result = bytearray()
    for at, original, receipts, notes, notice, change in history:
        drop = next(draws)
        q = original._replace(kind=0) if drop else original
        # Both masks are sealed before resuming the outcome generator.
        for line in (with_auth, without):
            result.append(line.issue(at, q, receipts, notes, notice, change))
        outcome = next(history)
        opening = original.kind == OPEN
        if not opening and drop:
            r, bit, size = outcome
            outcome = r._replace(status=None), bit, size
        if opening and outcome is not None:
            check(outcome[0].status is None and outcome[2] is None, "HTTP outcome")
        normal = with_auth.finish(q, outcome)
        absent = without.finish(q, None if opening else outcome)
        stats.update(n=1, drop=drop, open=opening, no_auth=outcome is None,
                     blocked=not absent, damaged=not normal)
    return bytes(result)


def validate(root):
    audit.provenance(root)
    saved = json.loads(read(HERE / "forecasts322.json", SEAL))
    for name, pin in saved["pins"].items():
        path = HERE / name
        read(path if path.exists() else LAB / name, pin)
    check(sha256(Path(dense.__file__).read_bytes()).hexdigest() == saved["binary"]["dense"],
          "kernel")
    rules = format262.table()
    schema = json.loads((HERE / "model222.json").read_bytes())
    summary, timing, masks = Counter(), Counter(), {}
    for i, rec in enumerate(archive.source(root)):
        check(rec["observation_end_s"] == 24 and len(rec["mutations"]) <= 1, "horizon")
        for mode in MODES:
            t = timing if mode == "clean" else Counter()
            raw = replay(rec, i, mode, schema, rules, summary, t)
            size, pin, blob = saved["records"].pop(f"{i}/{mode}")
            check(size == len(raw) and sha256(raw).hexdigest() == pin and
                  raw == zlib.decompress(b64decode(blob, validate=True)), (i, mode))
            masks[i, mode] = raw
    check(not saved["records"] and len(masks) == 12*49 and summary["n"] == 298312 and
          summary == saved["counts"], "total")
    print("verified positions", dict(summary), flush=True)
    print("once per archive", dict(timing), flush=True)
    return masks


def summarize(root, masks):
    groups, statuses = defaultdict(Counter), Counter()
    # Exact resource matching is label-side only. Within one run and target
    # pair occurrences by journal rank, without matching on either forecast.
    pairs = Counter()
    for i, rec in enumerate(archive.source(root)):
        direct = [e for e in rec["events"] if e["source"] == "http" and
                  e["target"] != "peer" and e["received_s"] < 24]
        auth = {x["request_id"]: x for x in rec["events"] if x["source"] == "auth"}
        views = []
        for e, ref, tag in zip(direct, reference(rec), audit.ordering(rec), strict=True):
            if e["method"] == "POST" and e["path"] == "/session":
                statuses[e["status"]] += 1
                item = auth.get(e["request_id"])
                check((item is None and e["status"] == 409) or
                      (item is not None and item["success"] == (e["status"] == 200)),
                      "post-hoc authorization")
            views.append((ref[3], ref[4] if tag == "before" else ref[3]))
        matched = defaultdict(lambda: defaultdict(list))
        for j, (e, phases) in enumerate(zip(direct, views, strict=True)):
            if e["method"] == "GET" and e["path"].startswith("/items/") and e["status"] == 200:
                for name, q in zip(("primary", "ordered"), phases, strict=True):
                    if q in (0, 3):
                        matched[name, e["target"], e["path"]][q].append(j)
        for mode in MODES:
            raw = masks.pop((i, mode))
            for (name, _, _), indices in matched.items():
                for j, k in zip(indices[0], indices[3]):
                    for arm in (0, 1):
                        x, y = raw[2*j+arm], raw[2*k+arm]
                        pairs[name, arm, x, y] += 1
            draws = mask_draws(i, mode)
            for e, phases, normal, offline in zip(direct, views, raw[0::2], raw[1::2], strict=True):
                dropped = next(draws)
                subsets = ["all"]
                if i in FULL:
                    subsets.append("full")
                if handler(e["method"], e["path"]) == CATALOG:
                    subsets.append("items")
                    if dropped:
                        subsets.append("items-hidden")
                    if e["status"] == 200:
                        subsets.append("items-ok")
                for name, q in zip(("primary", "ordered"), phases, strict=True):
                    for subset in subsets:
                        for arm, mask in (("normal", normal), ("absent", offline)):
                            g = groups[name, subset, q, arm]
                            g["n"] += 1
                            g["hit"] += mask == 1 << q
                            g["excluded"] += not (mask & 1 << q)
                            g["unsure"] += bool(mask & 1 << q) and mask != 1 << q
                            g["all6"] += mask == 63
    check(not masks and statuses == {200: 1150, 401: 448, 409: 1}, "outcomes")
    print("opening HTTP outcomes (labels only)", dict(statuses))
    print("exact pairs: view, 0 with or 1 without auth, q0 mask, q3 mask", dict(pairs))
    print("view subset q arm n hit excluded unsure all6")
    for key, g in sorted(groups.items()):
        if key[2] in (0, 3):
            print(*key, *(g[t] for t in ("n", "hit", "excluded", "unsure", "all6")))


if __name__ == "__main__":
    path = Path(sys.argv[1])
    predictions = validate(path)
    comparison = Counter()
    old_seal = "c78ebb00942265811507b1e33734f454d38d89419d39b92f7262a9896a638d01"
    for i, mode, pairs in prior.segments(old_seal):
        for (_, right), current in zip(pairs, predictions[i, mode][::2], strict=True):
            comparison["n"] += 1
            comparison["same"] += right[-3] == current
    print("311T right arm", dict(comparison))
    summarize(path, predictions)
