"""Passive retrospective support for a hidden current handler, older runs only.

An unambiguous *retrospective* assignment is supplied for evaluation.
Neither current outcome, handler, nor reference phase enters the signal.
"""
from collections import Counter
from pathlib import Path
import sys
from typing import NamedTuple

import capture221 as a
import capture236 as routing
from phase_request_handler_history import FORWARD, handler
from phase_request_two_lines import GAP


DEST = a.HERE / "transfer262.json"
PATHS = {"/handoff": "handoff", "/relay": "relay"}
MODES = ("linked", "previous_forward", "handoff", "relay", "different",
         "handoff_relay", "relay_handoff", "no_change", "relay_no_change")


def check(condition):
    if not condition:
        raise ValueError("invalid transfer audit")


def version():
    files = (Path(__file__), a.HERE/"PLAN262.md", Path(a.__file__), Path(a.REF.__file__),
             Path(routing.__file__), Path(routing.s.h.__file__),
             Path(a.ARCH.p.__file__), a.LAB/"phase_request_handler_history.py",
             a.LAB/"phase_request_two_lines.py")
    return {f.name:a.pin(f.read_bytes().replace(b"\r\n", b"\n")) for f in files}


class Previous(NamedTuple):
    time: int
    service: int
    subtype: str
    linked: bool
    preceding: str | None


class History:
    """Opaque lanes reset together when an owner cannot be established."""

    def __init__(self):
        self.trails = [None, None]

    def preceding(self, lane, at, service):
        if lane is None:
            return None
        last = self.trails[lane]
        if last and last.service == service and 0 < at-last.time <= GAP:
            return last
        return None

    def observe(self, lane, at, service, method):
        last = self.preceding(lane, at, service)
        if method != "POST" or not last:
            return ()
        selected = ["previous_forward", last.subtype]
        if last.linked:
            selected.append("linked")
        if last.preceding and last.preceding != last.subtype:
            selected.extend(("different", last.preceding + "_" + last.subtype))
        return tuple(selected)

    def close(self, lane, at, service, method, path, status, linked):
        if lane is None:
            self.trails = [None, None]
            return
        prior = self.preceding(lane, at, service)
        self.trails[lane] = None
        if handler(method, path) == FORWARD and 200 <= status < 300:
            self.trails[lane] = Previous(at, service, PATHS[path], linked,
                                         prior.subtype if prior else None)


def support(record, counts):
    """Require both keys or declare the strong source unobserved.

    Earlier archives have neither key. A time/size match is not a link.
    Stop if the published schema changes instead of treating keys as proofs.
    """
    for event in record["events"]:
        if event["source"] == "flow":
            counts["flow"] += 1
            counts["dual_key"] += int(bool(event.get("request_id") and
                                           event.get("downstream_request_id")))
    check(counts["dual_key"] == 0)


def inspect(record, counts):
    support(record, counts)
    services = {}
    history = History()
    switch = routing.change(record)
    # This reconstruction can depend on later client returns. It is not
    # a receipt available to the estimator when the current request starts.
    assignments = a.ARCH.p.targets(record)
    for stamp, index, event in a.ARCH.p.events(record):
        if event["target"] == "peer":
            continue
        lane = assignments[index][0]
        at = round(stamp*1e9)
        site = services.setdefault(event["target"], len(services))
        method = event["method"]
        counts["requests"] += 1
        if lane is None:
            counts["unresolved"] += 1
        else:
            check(lane in (0, 1))
            counts["routine_requests" if lane == 0 else "other_requests"] += 1
        signal = history.observe(lane, at, site, method)
        if signal:
            notice = routing.visible(switch, services, at)
            if not (notice and notice.service == site and
                    history.trails[lane].time < notice.received < at):
                signal += ("no_change",)
                if "relay" in signal:
                    signal += ("relay_no_change",)
            occurred = round(event["occurred_s"]*1e9)
            check(occurred <= at)
            before_event = history.trails[lane].time < occurred
            # Only the verifier sees the current class and reference.
            actual = handler(method, event["path"]) == FORWARD
            phase = assignments[index][1] if lane else 0
            check(phase in range(6))
            yield signal, before_event, lane, actual, phase
        history.close(lane, at, site, method, event["path"], event["status"], False)
    check(counts["routine_requests"] + counts["other_requests"] +
          counts["unresolved"] == counts["requests"])


def cell():
    return dict(n=0, runs=0, forward=0, routine=0, routine_forward=0,
                q4=0, q4_forward=0, before_event=0, phases=[0]*6)


def summarize(series):
    groups = {name:cell() for name in MODES}
    for stream in series:
        met = set()
        for selected, earlier, lane, correct, phase in stream:
            for name in selected:
                row = groups[name]
                met.add(name)
                row["n"] += 1
                row["forward"] += int(correct)
                row["routine"] += int(lane == 0)
                row["routine_forward"] += int(lane == 0 and correct)
                row["q4"] += int(phase == 4)
                row["q4_forward"] += int(phase == 4 and correct)
                row["phases"][phase] += 1
                row["before_event"] += int(earlier)
        for name in met:
            groups[name]["runs"] += 1
    for row in groups.values():
        check(sum(row["phases"]) == row["n"] and row["q4"] == row["phases"][4])
        check(row["routine_forward"] <= row["routine"] <= row["phases"][0])
    for key in ("n", "forward", "q4", "routine", "before_event"):
        check(groups["previous_forward"][key] == groups["handoff"][key] + groups["relay"][key])
        check(groups["different"][key] ==
              groups["handoff_relay"][key] + groups["relay_handoff"][key])
    return groups


def report(folder):
    pins = version()
    parts = {}
    for part in a.PARTS:
        runs = a.source(folder, part)
        counts = Counter(runs=len(runs), requests=0, routine_requests=0,
                         other_requests=0, unresolved=0, flow=0, dual_key=0)
        groups = summarize(inspect(run, counts) for run in runs)
        check(counts["requests"] == a.N[part])
        parts[part] = dict(counts=counts, groups=groups)
    check(pins == version())
    return dict(parts=parts, pins=pins, gap_ns=GAP, assignment="retrospective",
                sources={"r04":a.R04, **{k:v[1] for k, v in a.REF.ARCHIVES.items()}},
                phase_order=list(range(6)), delivery=None, corporate=None,
                linked_available=False, current_kind_used_for_selection=False)


if __name__ == "__main__":
    check(len(sys.argv) == 2 or sys.argv[2:] == ["--write"])
    result = report(Path(sys.argv[1]))
    print(a.verify_or_write(DEST, result, len(sys.argv) == 3))
    for part, data in result["parts"].items():
        print(part, data["counts"], data["groups"]["previous_forward"])
