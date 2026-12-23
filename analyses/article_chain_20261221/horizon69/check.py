"""Audit one frozen Windows series. Do not start workers or consult the wall clock."""
from collections import Counter
import io
import json
import random
from types import SimpleNamespace
import run


def check(ok):
    if not ok:
        raise ValueError("archive mismatch")


def main():
    path = run.HERE / "records.jsonl"
    protocol = run.HERE / "protocol.json"
    check(run.digest(path) == "717883bd9fca4f362bba9d914aabef2a0c264bf94e9c849bfc8677bc116dffd1")
    check(run.digest(protocol) == "a06c36609623d1fcf33b6b40fab8ee1316944b57290ba79c81729b4361d3a92b")
    meta = json.loads(protocol.read_bytes())
    check(meta["sha256_lf"] == {p.name: run.digest(p) for p in run.FILES})
    cases = [[q,s] for q in run.cmd.ALL for s in run.STATES]*6
    random.Random(6901).shuffle(cases)
    lines = path.read_bytes().splitlines()
    check(meta["cases"] == cases and len(lines) == len(cases) == 180)
    results = {s: Counter() for s in run.STATES}
    delays = {s: [] for s in run.STATES}
    previous_exit = 0
    for i, raw in enumerate(lines):
        x = json.loads(raw)
        check(x["index"] == i and [x["phase"], x["state"]] == cases[i])
        state = x["state"]
        row, issue = x["response"], x["issued"]
        q = x["phase"]
        tick, sent = issue["tick_ns"], issue["issued_ns"]
        arrived, checked, final = row["received_ns"], row["checked_ns"], x["final"]
        grid, = x["roster"]
        end = grid["end_ns"]
        check(tick == grid["origin_ns"]+grid["period_ns"] and grid["tick_count"] == 1
              and grid["period_ns"] == 100_000_000)
        check(end == tick + (5_000_000 if state == "expired" else 100_000_000))
        check(previous_exit < x["ready"] < tick <= sent <= arrived <= checked <= final)
        previous_exit = x["exited"]
        check(x["finished"] <= x["exited"] and issue["phases"] == [q])
        active = state in ("active","expired")
        if active:
            check(final < x["finished"])
        else:
            check(sent < x["finished"] <= x["exited"] < arrived)
        if state == "expired":
            check(sent < end <= arrived and checked < issue["valid_until_ns"])
        events = [(t, json.loads(event)) for t,event in x["pending"]]
        check([msg for t,msg in events if t<tick] ==
              [run.old.fixture(e, grid["origin_ns"]) for _,e in run.old.data.series(q)])
        later = [(t,msg) for t,msg in events if t>=tick]
        if state == "reported":
            (at, msg), = later
            check(x["exited"] <= at < arrived and msg["body"]["asof_ns"] == x["finished"])
        else:
            check(not later)
        if state == "gap":
            at, failure = x["failure"]
            check(failure == "known_gap" and x["exited"] <= at < arrived)
        else:
            check(x["failure"] is None)
        # Reproduce the issuer and handoff from the sealed cut and actual receiver stamps.
        times = iter((arrived,checked))
        log = run.hand.Registration(SimpleNamespace(domain=run.cmd.KEY[4], now_ns=times.__next__))
        log.pending.extend(x["pending"])
        log.failure = x["failure"]
        guard = run.cmd.c.CommandCohort([run.cmd.KEY], run.old.SOURCES, run.old.POLICY, *run.old.SERVICE)
        replay, = run.hand.receive(io.BytesIO((json.dumps(issue)+"\n").encode()), x["roster"],
                                   guard, log, "local-recipient", 250_000_000)
        check(row == replay and row["automatic_defender_action_authorized"] is False)
        # Separate arithmetic check, using worker stamps instead of a process object.
        limit = min(tick + grid["period_ns"], end, issue["valid_until_ns"])
        keep = (state not in ("gap","reported") and checked < limit and checked-tick<=250_000_000)
        check(row["phases"] == ([q] if keep else run.cmd.ALL))
        check(row["valid_until_ns"] == (limit if keep else None))
        check(x["retained"] == (keep and active and final < limit and final-tick<=250_000_000))
        check(x["negative"] == [False,False])
        totals = results[state]
        totals.update(n=1, handoff=keep, final=x["retained"], within=final-tick<=250_000_000,
                      superseded=row["reason"]=="superseded")
        delays[state].append(final-tick)
    for state, totals in results.items():
        d = sorted(delays[state])
        print(state, dict(totals), "p50 p95 ns", *(d[(p*len(d)-1)//100] for p in (50,95)))


if __name__ == "__main__":
    main()
