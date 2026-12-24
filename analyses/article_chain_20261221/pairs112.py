"""Retrospective r06 matching. Reads and roles stay in memory, outside the estimator."""
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from decimal import Decimal
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ownership108 as source
from ownership108 import check

STOP = Decimal(24)
SHORT = Decimal("0.250")


@dataclass(frozen=True)
class Stage:
    profile: str
    short: bool
    readings: tuple


def _population(records):
    """Build the denominator before selection, even for empty or censored phases."""
    check(len({row["run_id"] for row in records}) == len(records), "duplicate run")
    routine, stages = [], []
    for row in sorted(records, key=lambda x: x["run_id"]):
        check(row["observation_end_s"] == 24 and row["clock"] == "common_monotonic_in_one_process",
              "wrong recording clock")
        ts = [Decimal(str(r["time_s"])) for r in row["truth"]]
        qs = [r["state"] for r in row["truth"]]
        check(ts and ts == sorted(set(ts)) and all(a != b for a,b in zip(qs, qs[1:])),
              "invalid phase intervals")
        normal, profile = row["scenario"] == 0, row["profile"]
        check(not normal or set(qs) == {0}, "invalid routine reference")
        assigned = defaultdict(list)
        for item in source.reads(row):
            event = row["events"][item.event]
            k = bisect_right(ts, Decimal(str(event["received_s"])))-1
            check(k >= 0 and k == bisect_right(ts, Decimal(str(event["occurred_s"])))-1
                  and item.phase == qs[k], "event crosses a phase boundary")
            if normal and item.role == "legit":
                routine.append((profile, item))
            elif item.phase == 5 and item.role == "agent":
                assigned[k].append(item)
        for k, start in enumerate(ts):
            if k and start < STOP and (qs[k-1], qs[k]) == (4, 5):
                end = min(STOP, ts[k+1]) if k+1 < len(ts) else STOP
                stages.append(Stage(profile, end-start < SHORT, tuple(assigned[k])))
    return routine, stages


def _key(item):
    return item.run_id, item.event


def _match(routine, stages, first, same_profile=True):
    """Maximum matching of transitions to routine reads via augmenting paths."""
    check(type(first) is bool, "expected first-read flag")
    pool = defaultdict(list)
    for profile, item in routine:
        pool[profile if same_profile else None, item.signature].append(item)

    edges = []
    for stage in stages:
        choices = {}
        for agent in stage.readings[:1] if first else stage.readings:
            for benign in pool[stage.profile if same_profile else None, agent.signature]:
                # With a repeated signature keep the earliest eligible agent read.
                choices.setdefault(_key(benign), (benign, agent))
        edges.append(choices)

    owner = {}
    def place(i, seen):
        for key in edges[i]:
            if key not in owner:
                owner[key] = i
                return True
        for key in edges[i]:
            if key not in seen:
                seen.add(key)
                if place(owner[key], seen):
                    owner[key] = i
                    return True
        return False

    for i in range(len(stages)):
        place(i, set())
    chosen = {i:edges[i][key] for key,i in owner.items()}
    check(len(chosen) == len(owner) and
          len({_key(r) for pair in chosen.values() for r in pair}) == 2*len(chosen),
          "reused transition or event")
    return [chosen[k] for k in sorted(chosen)], [bool(row) for row in edges]


def pairs(records, first=False):
    """Return pairs of ownership108.Read objects for a single fixed population.

    Match an entirely routine stream to one q4->q5 interval of the same load
    profile. first=True restricts that interval to its first direct successful
    read unambiguously attributed to the agent in the original complete log.
    """
    return _match(*_population(records), first)[0]


def report(records):
    routine, stages = _population(records)
    rows = {r["run_id"]:r for r in records}
    def early(item):
        row = rows[item.run_id]
        ts = [Decimal(str(v["time_s"])) for v in row["truth"]]
        when = Decimal(str(row["events"][item.event]["received_s"]))
        return when-ts[bisect_right(ts, when)-1] <= SHORT

    out = dict(archive_sha256=source.ARCHIVES["r06"][1], streams=len(records),
               routine_streams=sum(r["scenario"] == 0 for r in records),
               routine_reads=len(routine), transitions=len(stages),
               with_agent_read=sum(bool(s.readings) for s in stages),
               short_agent_reads=sorted(len(s.readings) for s in stages if s.short))
    for first in (False, True):
        group = {}
        for same_profile in (True, False):
            matches, eligible = _match(routine, stages, first, same_profile)
            group["profile" if same_profile else "any_profile"] = dict(
                with_candidate=sum(eligible), pairs=len(matches),
                original_receipt_within_250ms=sum(early(b) for _,b in matches),
                short_with_candidate=sum(ok and s.short for s,ok in zip(stages,eligible,strict=True)),
                routine_runs=len({a.run_id for a,_ in matches}),
                agent_runs=len({b.run_id for _,b in matches}),
                routine_cuts=len({(a.run_id, a.cut_ns) for a,_ in matches}),
                agent_cuts=len({(b.run_id, b.cut_ns) for _,b in matches}))
        out["first" if first else "any"] = group
    return out


if __name__ == "__main__":
    data = report(source.runs(Path(sys.argv[1]), "r06"))
    print(json.dumps(data, sort_keys=True, indent=2))
