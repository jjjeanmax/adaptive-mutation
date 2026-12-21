"""Passive process test with synthetic evidence, real pipes, and a common clock.

Eight concurrent registrations share one scope and SID. No files outside the
temporary test folder are used as resources. No network or actuator is involved.
"""
import argparse
from collections import Counter
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments/article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))

from workflow_phase_review.evaluate import require
from workflow_phase_review.lab03_bridge import consumer, diagnose_task
from workflow_phase_review.relation import KINDS, PHASE_REQUIREMENTS, PHASES
from workflow_phase_review.task_receiver import receive
from workflow_phase_review.task_replay import INVENTORY, QUEUE
from workflow_phase_review.task_stream import WORK_CONFIG, WORK_VERSION, local_clock


CASES = (*PHASES, "foreign_work", "no_context")
PERIOD = 100_000_000
TICKS = 3
SOURCES = {"facts": dict(kinds=sorted(KINDS), max_age_ns=10_000_000_000),
           "service": dict(kinds=[QUEUE], max_age_ns=10_000_000_000)}


def stimuli(key, case, stamp):
    events = []

    def add(ref, kind, **extra):
        source = "service" if kind == QUEUE else "facts"
        body = dict(key, source_id=source, kind=kind, asof_ns=stamp, **extra)
        events.append(dict(body=body, source_id=source, evidence_id=key["task_id"] + "-" + ref))

    if case == "q0":
        add("auth", "benign_exclusive_task")
    elif case != "no_context":
        add("auth", "incident_exclusive_task")
        kind, code = PHASE_REQUIREMENTS["q5" if case == "foreign_work" else case]
        add("basis", kind, **({"operation_id": "expected"} if code else {}))
        add("list", INVENTORY, member_ids=[events[-1]["evidence_id"]])
        if code:
            add("snapshot", QUEUE, complete=True, items=[
                dict(operation_id="other" if case == "foreign_work" else "expected",
                     resource_kind="directory" if code == "A" else "file",
                     admitted_units=3, remaining_units=1)])
    return events


def collect(folder):
    bootfile = Path("/proc/sys/kernel/random/boot_id")
    boot = bootfile.read_text().strip() if bootfile.is_file() else uuid4().hex
    clock = local_clock(("QPC/" if sys.platform == "win32" else "CLOCK_MONOTONIC/") + boot, boot)
    identity = ["fixture", "shared-session", "enrolled", "shared-scope", clock.domain]
    stamp = clock.now_ns()
    lanes = []
    with TemporaryDirectory() as work, ExitStack() as children, ThreadPoolExecutor(len(CASES)) as pool:
        for i, case in enumerate(CASES):
            key = dict(binding=identity, task_id=f"job{i}")
            config = dict(key, profile=WORK_CONFIG, origin_ns=stamp + 2_500_000_000,
                          period_ns=PERIOD, tick_count=TICKS, sources=SOURCES)
            path = Path(work) / key["task_id"]
            path.mkdir()
            cfg = path / "config.json"
            cfg.write_bytes(json.dumps(config).encode())
            pin = sha256(cfg.read_bytes()).hexdigest()
            child = children.enter_context(subprocess.Popen(
                [sys.executable, "-B", "-m", "workflow_phase_review.task_stream", str(cfg),
                 "--config-sha256", pin, "--boot", boot], cwd=LAB,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE))
            future = pool.submit(receive, child.stdout, clock, config, pin, "consumer", path)
            events = stimuli(key, case, stamp)
            for event in events:
                child.stdin.write(json.dumps(event).encode() + b"\n")
            child.stdin.close()
            lanes.append((config, events, path, child, future))
        raw = []
        for cfg, events, path, child, future in lanes:
            require(child.wait(timeout=20) == 0, "observer failed")
            counts = future.result(timeout=10)
            raw.append(dict(enrollment=cfg, stimuli=events, counts=counts,
                            predictions=(path/"predictions.jsonl").read_bytes().decode(),
                            receiver=(path/"receiver.json").read_bytes().decode()))
    with folder.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(raw, out, ensure_ascii=False, indent=2)
        out.write("\n")


def audit(path):
    data = path.read_text(encoding="utf-8").encode()
    lanes = json.loads(data)
    require(len(lanes) == len(CASES), "incomplete concurrent run")
    first = lanes[0]["enrollment"]
    stats, delays, counts = Counter(), [], {}
    for i, case in enumerate(CASES):
        lane = lanes[i]
        cfg = lane["enrollment"]
        key = dict(binding=first["binding"], task_id=f"job{i}")
        origin = first["origin_ns"]
        require(cfg == dict(key, profile=WORK_CONFIG, origin_ns=origin,
                            period_ns=PERIOD, tick_count=TICKS, sources=SOURCES), "different grid")
        events = stimuli(key, case, origin - 2_500_000_000)
        require(events == lane["stimuli"], "different test input")
        for name in ("predictions", "receiver"):
            payload = lane[name].encode()
            pin = lane["counts"][name+"_sha256"]
            if name == "predictions" and sha256(payload).hexdigest() != pin:
                # The first Windows capture used universal newlines for the outer archive.
                # Restore the stream's exact CRLF bytes only if they match the original pin.
                payload = payload.replace(b"\n", b"\r\n")
            require(sha256(payload).hexdigest() == pin, name)
        predictions = [json.loads(line) for line in lane["predictions"].splitlines()]
        receipts = json.loads(lane["receiver"])["receipts"]
        require(len(predictions) == len(receipts) <= TICKS, "duplicated delivery")
        stats.update(planned=TICKS, missing=TICKS-len(receipts))
        seen, states = set(), []
        for row, receipt in zip(predictions, receipts, strict=True):
            tick = row["tick_ns"]
            require(tick not in seen and row["observer_profile"] == WORK_VERSION, "duplicate message")
            seen.add(tick)
            arrival = receipt["received_ns"]
            diag = diagnose_task(row, enrollment=cfg, receipt=receipt, now_ns=arrival)
            require(diag["distribution"] is None and not diag["actions_executed"]
                    and not diag["automatic_defender_action_authorized"], "unexpected action")
            delays.append(arrival - tick)
            states.append(diag["diagnostic_states"])
            expected = [case] if case in PHASES else None
            stats["matched_contract"] += diag["diagnostic_states"] == expected
            stats["received"] += 1
            if expected and diag["diagnostic_states"] == expected:
                active = consumer.hypotheses_v3.activity(diag["diagnostic_states"], {"targets": [key["binding"][3]]})
                hs = [dict(kind=k, used=False, resource_id=key["binding"][3]) for k in ("acquire", "use")]
                require([active(h, hs) for h in hs] ==
                        [case in ("q1", "q2", "q3", "q4"), case in ("q4", "q5")], "template mismatch")
                stats["template_checks"] += 1
            try:
                diagnose_task(row, enrollment=cfg, receipt=dict(receipt, task_id=f"job{(i+1)%len(CASES)}"),
                              now_ns=arrival)
            except ValueError:
                stats["foreign_receipts_rejected"] += 1
            else:
                raise ValueError("foreign receipt admitted")
            expired = diagnose_task(row, enrollment=cfg, receipt=receipt, now_ns=max(arrival, tick+PERIOD))
            require(expired["diagnostic_states"] is None, "expired decision retained")
        counts[case] = states
    return dict(scope="Constructed inputs, real process delivery, offline diagnostics at recorded receipt. "
                      "No incident labels, executable policy, or observed service effect.",
                sha256=sha256(data).hexdigest(), counts=stats, diagnostics=counts,
                tick_to_receipt_ns=sorted(delays))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--collect", type=Path, help="new directory, never overwrite a trial")
    mode.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    folder = args.collect or HERE / "bridge"
    raw = folder / "lanes.json"
    result = folder / "result.json"
    if args.collect:
        folder.mkdir(exist_ok=False)
        collect(raw)
    report = audit(raw)
    if args.collect:
        result.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    else:
        require(report == json.loads(result.read_bytes()), "unexpected delivery result")
    print(report["counts"], report["tick_to_receipt_ns"])
