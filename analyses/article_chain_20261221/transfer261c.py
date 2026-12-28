"""Retrospective distribution of a fixed prior-opening pattern in older runs.

The line assignment may require later returns. It is not a forecast input.
No endpoint names, examples, tokens or per-run results are persisted.
"""
from collections import Counter
from pathlib import Path
import sys

import capture221 as a
import capture236 as prior
from phase_request_handler_history import OPEN, handler
from phase_request_two_lines import GAP


DEST = a.HERE / "transfer261c.json"
GROUPS = ("all", "routine", "other")
STATES = ("all", "no_notice", "notice", "unknown_delivery")


def check(condition):
    if not condition:
        raise ValueError("invalid retrospective observation")


def version():
    files = (Path(__file__), a.HERE/"PLAN261C.md", Path(a.__file__),
             Path(prior.__file__), Path(prior.s.h.__file__), Path(a.REF.__file__),
             Path(a.ARCH.p.__file__), a.LAB/"phase_request_handler_history.py",
             a.LAB/"phase_request_two_lines.py")
    return {f.name:a.pin(f.read_bytes().replace(b"\r\n", b"\n")) for f in files}


def arrivals(record):
    assignments = a.ARCH.p.targets(record)
    services = {}
    mutations = record.get("mutations")
    available = mutations is not None and all(m.get("received_s") is not None and
                                             m.get("completed_s") is not None
                                             for m in mutations)
    change = prior.change(record) if available else None
    for stamp, index, event in a.ARCH.p.events(record):
        if event["target"] == "peer":
            continue
        at = round(stamp*1e9)
        place = services.setdefault(event["target"], len(services))
        note = prior.visible(change, services, at)
        lane, phase = assignments.pop(index)
        method = event["method"]
        # A GET contributes no response, handler, size or other result.
        opening = method == "POST" and handler(method, event["path"]) == OPEN
        code = event["status"] if opening else None
        yield at, lane, place, code, method == "GET", phase, available, note
    check(not assignments)


def matches(events, counts):
    # Per-line state consists of the previous timestamp, service, length of
    # the failure suffix, and whether the immediately prior call opened it.
    history = [None, None]
    for at, lane, service, code, read, phase, available, note in events:
        counts["requests"] += 1
        if lane is None:
            history = [None, None]
            counts["unresolved"] += 1
            continue
        check(lane in (0, 1) and phase in range(6))
        counts["routine_requests" if lane == 0 else "other_requests"] += 1
        prev = history[lane]
        history[lane] = None
        if prev is not None:
            last, old, failures, opened = prev
            if old != service or not 0 < at-last <= GAP:
                prev = None
        if read:
            if prev is not None and opened:
                state = "no_notice" if available else "unknown_delivery"
                if (note is not None and note.service == service
                        and last < note.ended <= note.received < at):
                    check(available)
                    state = "notice"
                yield lane, state, phase
            continue
        n = failures if prev is not None and not opened else 0
        if code == 401:
            history[lane] = at, service, n+1, False
            if n == 2:
                counts["failure_streaks"] += 1
        elif code == 200 and n >= 3:
            history[lane] = at, service, n, True
            counts["qualified_openings"] += 1


def summarize(series):
    totals = Counter(requests=0, routine_requests=0, other_requests=0, unresolved=0,
                     failure_streaks=0, qualified_openings=0, runs=0)
    strata = {group:{name:dict(n=0, runs=0, phases=[0]*6, stream_phases=[0]*6)
                     for name in STATES} for group in GROUPS}
    for events in series:
        totals["runs"] += 1
        seen = set()
        for lane, state, phase in matches(events, totals):
            task_phase = phase if lane else 0
            for group in ("all", "other" if lane else "routine"):
                for name in ("all", state):
                    cell = strata[group][name]
                    cell["n"] += 1
                    cell["phases"][task_phase] += 1
                    cell["stream_phases"][phase] += 1
                    seen.add((group, name))
        for group, name in seen:
            strata[group][name]["runs"] += 1
    check(totals["requests"] == totals["routine_requests"] +
          totals["other_requests"] + totals["unresolved"])
    check(strata["all"]["all"]["n"] <= totals["qualified_openings"] <= totals["failure_streaks"])
    for by_state in strata.values():
        check(sum(by_state[s]["n"] for s in STATES[1:]) == by_state["all"]["n"])
        for cell in by_state.values():
            check(sum(cell["phases"]) == cell["n"] == sum(cell["stream_phases"]))
    return dict(counts=totals, groups=strata)


def report(folder):
    pins = version()
    parts = {}
    for part in a.PARTS:
        parts[part] = summarize(arrivals(run) for run in a.source(folder, part))
        check(parts[part]["counts"]["requests"] == a.N[part])
    check(version() == pins)
    return dict(pins=pins, parts=parts, gap_ns=GAP, phase_order=list(range(6)),
                source={"r04":a.R04, **{k:v[1] for k, v in a.REF.ARCHIVES.items()}},
                assignment="retrospective", delivery=None, corporate=None,
                phases="routine line assigned q0, other line assigned stream phase",
                stream_phases="recorded stream phase at service registration")


if __name__ == "__main__":
    check(len(sys.argv) == 2 or sys.argv[2:] == ["--write"])
    result = report(Path(sys.argv[1]))
    print(a.verify_or_write(DEST, result, len(sys.argv) == 3))
    for part, data in result["parts"].items():
        print(part, data["counts"], data["groups"]["all"])
