"""Passive timing sensitivity on existing records. No measurement or training.

python -I -B stress333.py ROOT

Keep the original intake cohort. Scale the simultaneous HTTP timeline of
both clients, including the public rotation clock and the mutation clock.
Preserve the measured HTTP-to-client delay of each token in ns. Rebuild
the visible receipt prefix from scratch. The 30 ms recovery delay is fixed.
At 0.5x some synthetic receipts cross the next request of the same actor.
This tests delayed observation, not feasibility for a serial client.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture330 as run
from capture330 import cap, d, v
from phase_request_epoch_quarantine import Isolated
from score294 import PROTOCOL

SCALES = (1, 0.5, 1.25, 1.5, 2, 3, 4, 5, 10)
RAW = "971be7876bb98b8252884c64168d6a19237db3031e4e5677fd824d716f18323b"
BASE = "25edbb8f2f6bab021fc3ca2bb17e04ceb49e99109edd9e2380b9156e2885bbfa"
LOST = "1a1d7a6bd605bf90e277d1633094c736a5855b6dff68873b896d17bf9c94020a"


def check(ok):
    if not ok:
        raise ValueError("archive, alignment or baseline mismatch")


def load(name, pin):
    data = (HERE / name).read_bytes().replace(b"\r\n", b"\n")
    check(sha256(data).hexdigest() == pin)
    return json.loads(data)


def scaled(rec, index, factor):
    # Include the unseen tail when joining client receipts to their own
    # requests. Only original requests below the original horizon are scored.
    stamps = {e["request_id"]: cap.p.stamp(e) for e in rec["events"]
              if e["source"] == "http" and e["target"] != "peer"}
    routes = [(e["target"], v.h.subtype(e["path"])) for e in rec["events"]
              if cap.p.direct(e)]

    def clock(ns):
        return round(ns * factor)

    def arrival(t, token):
        origin = stamps[token]
        check(origin <= t)
        return clock(origin) + (t - origin)

    notes = sorted((r._replace(returned=arrival(r.returned, r.token),
                               received=arrival(r.received, r.token))
                    for r in cap.t.notes(rec["clients"], 0, "both")),
                   key=lambda r: r.received)
    client, server = d.sources(rec)
    # A server rotation may predate the HTTP completion. Its timestamp
    # is not a client delivery delay.
    locators = (
        {k: [r._replace(received=arrival(r.received, k)) for r in rows]
         for k, rows in client.items()},
        {k: [r._replace(received=clock(r.received)) for r in rows]
         for k, rows in server.items()})
    stream = cap.stream(rec, index, "clean")
    events = []
    pos = 0
    for t, q, _, notice, change, _ in stream:
        now = clock(t)
        start = pos
        while pos < len(notes) and notes[pos].received < now:
            pos += 1
        batch = tuple(notes[start:pos])
        seen = tuple(cap.Seen(z.token, z.after, z.received) for z in batch)
        if notice is not None:
            check(notice[0] == notice[1])
            notice = tuple(map(clock, notice))
        if change is not None:
            check(change.ended == change.received)
            change = cap.Change(change.service, clock(change.ended), clock(change.received))
        site, kind = routes[len(events)]
        event = (now, q, seen, notice, change, batch)
        auth, result, erased = next(stream)
        check(not erased)
        events.append((event, kind if q.kind == 4 else None, auth, result, site))
    check(len(events) == len(routes))
    return events, locators


def simulate(rec, index, factor, factory):
    events, locators = scaled(rec, index, factor)
    tracker = Isolated(factory)
    masks = bytearray()
    for ev, kind, auth, result, _ in events:
        masks.append(tracker.issue(ev, subtype=kind))
        tracker.finish(ev[1].token, authorizations=auth, ordinary=result)
    answers = {"intact329b": bytes(masks)}
    witness = None
    if index in cap.FULL:
        # Select the first opening loss for this diagnostic. The estimate
        # for that position is issued before suppressing the completion.
        j = next(i for i, row in enumerate(events) if row[2] is not None)
        packet, joined, branched = run.replay(events, locators, factory, j, 30)
        witness = (j, [packet, joined, branched])
        answers["first_loss330_30ms"] = cap.unpack(packet)[::4]
    return events, answers, witness


def score(group, events, masks, record, group_delays):
    # Only the scoring side reads the actor, episode and phase.
    refs = PROTOCOL.reference(record)
    ordered = PROTOCOL.phases(refs, PROTOCOL.order.ordering(record), "ordered")
    previous = {}
    for row, mask, ref, q in zip(events, masks, refs, ordered, strict=True):
        event = row[0]
        at, call = event[:2]
        name, primary = ref[2:4]
        item = group[name]
        item.update(n=1, primary_correct=int(mask == 1 << primary),
                    primary_excluded=int(not (mask & (1 << primary))),
                    ordered_correct=int(mask == 1 << q),
                    ordered_excluded=int(not (mask & (1 << q))),
                    q0_only=int(mask == 1))
        if name in previous:
            last, end = previous[name]
            long = at - last > 250_000_000
            item.update(overlap=int(at < end), equal_receipt=int(at == end),
                        long_gaps=int(long), after_gap_q0=int(long and mask == 1),
                        after_gap_false_q0=int(long and mask == 1 and q != 0))
        previous[name] = (at, at + group_delays[call.token])


def run_check(root):
    files = sorted((root / "private_runs").glob("*.json"), key=lambda f: f.stem)
    rows = [f.read_bytes() for f in files]
    check(len(rows) == 12 and sha256(b"".join(sha256(x).digest() for x in rows)).hexdigest() == RAW)
    base = load("forecasts329b.json", BASE)["records"]
    lost = load("forecasts330.json", LOST)["runs"]
    _, _, _, factory = d.prior.prior.engines()
    counts = Counter()
    all_scores = {key: {str(s): defaultdict(Counter) for s in SCALES}
                  for key in ("intact329b", "first_loss330_30ms")}
    for i, raw in enumerate(rows):
        record = json.loads(raw)
        direct = {e["request_id"]: cap.p.stamp(e) for e in record["events"]
                  if cap.p.direct(e)}
        group_delays = {r.token: r.returned - direct[r.token]
                        for r in cap.t.notes(record["clients"], 0, "both") if r.token in direct}
        for factor in SCALES:
            events, answers, witness = simulate(record, i, factor, factory)
            if factor == 1:
                check(answers["intact329b"] == cap.unpack(base[f"{i}/clean"]))
                counts["intact_masks"] += len(events)
                if witness:
                    gap, packet = witness
                    check(lost[f"{i}/0/{gap}"][2] == packet)
                    counts["loss_masks"] += len(events)
                    counts["loss_packets"] += 1
            for name, masks in answers.items():
                score(all_scores[name][str(factor)], events, masks, record, group_delays)
    check(counts == {"intact_masks": 6088, "loss_masks": 2311, "loss_packets": 4})
    return {"reference_checks": counts, "scales": all_scores}


if __name__ == "__main__":
    print(json.dumps(run_check(Path(sys.argv[1])), sort_keys=True))
