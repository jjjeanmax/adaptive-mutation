"""Replay the W1 forgeries of Codex messages 30 and 31 against one version of evaluate_v3.py.

    python -X utf8 -B replay_faults_w1.py <stand directory of the revision>

The stand directory holds evaluate_v3.py, stand_common_v3.py and controls_run_v3/wire56-3300 of one
revision. For an earlier revision extract it first, for example
    git archive 04d5bfe analyses/claude_validation/common | tar -x -C <new empty directory>
and pass <that directory>/analyses/claude_validation/common/stand.

Every forgery is applied in memory to a copy of the stored W1 journals of that revision; nothing on
disk changes and no host is contacted. The changed record is the meter record seq 49 (slot 24,
planned order 4), as in Codex's copies. One JSON line per case: the forgery, whether integrity was
accepted (exit code 0 of the command line) or not (exit code 3), the pair outcomes, the failure
kinds and, from the revision after message 31 on, the status of the service confirmation. A refusal
(exit code 2) is printed as REFUSED.
"""
from __future__ import annotations

import json
import sys
from copy import deepcopy
from pathlib import Path

CASES = ("none", "answer_after_record", "wall_utc_minus_1", "service_journal_removed", "one_service_answer_removed",
         "service_answer_repeated_own_seq", "service_answer_repeated_same_seq", "meter_record_repeated")


def _service(logs: dict) -> list:
    (name,) = [k for k in logs if k.startswith("service-")]
    return logs[name]


def forge(original: dict, case: str) -> dict:
    logs = deepcopy(original)
    (meter_name,) = [k for k in logs if k.startswith("meter-")]
    meter = logs[meter_name]
    (row,) = [r for r in meter if r["seq"] == 49]
    if row["event"] != "request" or row["req_seq"] != 24 or row["planned_order"] != 4:
        raise SystemExit("meter record seq 49 is not the planned request of slot 24 in this W1")
    if case == "answer_after_record":
        row["answered_perf_ns"] = row["perf_ns"] + 1
        row["latency_ns"] = row["answered_perf_ns"] - row["sent_perf_ns"]
    elif case == "wall_utc_minus_1":
        row["wall_utc_ns"] = -1
    elif case == "service_journal_removed":
        del logs[next(k for k in logs if k.startswith("service-"))]
    elif case == "one_service_answer_removed":
        svc = _service(logs)
        del svc[next(n for n, r in enumerate(svc) if r["event"] == "answer")]
        for n, r in enumerate(svc, 1):
            r["seq"] = n
    elif case == "service_answer_repeated_own_seq":
        svc = _service(logs)
        dup = deepcopy(next(r for r in svc if r["event"] == "answer"))
        dup.update(seq=svc[-1]["seq"] + 1, perf_ns=svc[-1]["perf_ns"] + 1000, mono_ns=svc[-1]["mono_ns"],
                   wall_utc_ns=svc[-1]["wall_utc_ns"])
        svc.append(dup)
    elif case == "service_answer_repeated_same_seq":
        svc = _service(logs)
        svc.append(deepcopy(next(r for r in svc if r["event"] == "answer")))
    elif case == "meter_record_repeated":
        i = meter.index(row)
        dup = deepcopy(row)
        meter.insert(i + 1, dup)
        for n, r in enumerate(meter, 1):
            r["seq"] = n
    elif case != "none":
        raise SystemExit(f"unknown case {case}")
    return logs


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    root = Path(argv[0]).resolve(strict=True)
    sys.path.insert(0, str(root))
    import evaluate_v3 as evaluator  # noqa: E402  (the version under test)

    original, _ = evaluator.load_dir(root / "controls_run_v3" / "wire56-3300")
    for case in CASES:
        logs = forge(original, case)
        try:
            res = evaluator.evaluate_journals(logs)
        except evaluator.JoinError as exc:
            print(json.dumps({"case": case, "result": "REFUSED", "detail": str(exc)}, ensure_ascii=False))
            continue
        print(json.dumps({"case": case, "accepted": res["integrity"]["accepted"],
                          "pairs": [p["pair_outcome"] for p in res["pairs"]],
                          "success_unverified": [p.get("success_unverified") for p in res["pairs"]],
                          "failure_kinds": sorted({f["kind"] for f in res["integrity"]["failures"]}),
                          "service_confirmation": (res.get("service_confirmation") or {}).get("status")},
                         ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
