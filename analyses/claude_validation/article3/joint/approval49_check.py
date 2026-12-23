"""Joint check of message 16 of Codex: closed_loop/approval49 (article 3), outcomes and recognition.

Evidence kinds.  Every count below is a recount of old journals («пересчёт старых
журналов»): the frozen files of approval49/observed are read and joined by the recorded
identifier ``identity.operation``; across modes tasks are joined by the plan key
(block, case, extra) taken from ``truth.jsonl``.  The statements about who creates the
approval history and what the estimator receives are code reading («чтение кода») of
approval49/{run,observer,stock}.py, ledger48/{node,stock,run}.py, reservation/{client,sink,
monitor,run}.py, contrast26/run.py and fixture.py.  The continuation of the client beyond the
fourth step is a calculation model («расчётная модель») of reservation/client.py; it is
validated on the four recorded steps and its results are stored only under keys that start
with ``computed_``.  Nothing here is a new measurement: no service was run, no action was
executed or timed.  Numbers that need the reference role, the planned condition (case, link)
or the plan key are labelled «расчёт с эталонной ролью, контроллеру недоступно».

The program only reads.  It does six things.

1. Integrity: sha256 of index.json against the pin published by Codex, of every observed
   file against index.json, frozen.json, public.json, the first rows of recorder.jsonl and
   source.jsonl, and the code pins of public.json against the checked-out files.
2. Runs the README commands of Codex (not replay) in a PRIVATE temporary copy, each in a
   separate interpreter ``python -B -S -m ...`` from the copied ``closed_loop`` directory:
   ``unittest approval49.test_approval approval49.test_results``, ``approval49.audit``,
   ``approval49.independent``.  His modules are never imported here.
3. Own reader (no code of Codex): per task the proposed (selected), admitted (allowed) and
   applied actions, the phase set, the four receipts of the recipient database, the goal
   within 3 s, the background norm (every work call 200 and at most 100 ms), timing marks on
   the coordinator clock; per mode the table of README; recognition by role; the comparison
   without and with the approval history; equality of the phase and the direct methods.
4. Beyond four steps: per-tick profiles of every task that did not reach three fragments,
   proof that the archive holds nothing after the fourth step, the deadline and the largest
   last receipt, and the client model of reservation/client.py for further ticks.
5. Traceability: recipient rows equal to the relayed service reply, binding of the history,
   whether the history is a function of the plan condition, fixation commits (read-only git).
6. Compares every number of approval49/README.md checked here with the own recount.

Usage (from this directory; the series is found by common/paths.py, set CV_MAIN_ROOT to a
checkout of main c10df67 while this branch is behind it):
    python -X utf8 -B approval49_check.py            # print the JSON
    python -X utf8 -B approval49_check.py --write    # also store approval49_check.json
    python -X utf8 -B approval49_check.py --check    # recompute and compare with the stored JSON
    python -X utf8 -B approval49_check.py --no-codex # skip step 2 (the stored JSON keeps it)
Exit status: 0 if every check holds (and, with --check, the recount equals the stored JSON),
1 if a recount disagrees with a number of Codex, a check fails or the stored JSON differs,
2 if the series approval49 is absent.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CV = HERE.parents[1]
if str(CV) not in sys.path:
    sys.path.insert(0, str(CV))
from common import paths  # noqa: E402

OUTPUT = HERE / "approval49_check.json"
SERIES = "approval49"
MAIN_REVISION = "c10df67"
INDEX_SHA = "357df2268c918f6263b1814b0913ae1a2eb115a5dd2f0c932d846bc360bcc826"   # independent.INDEX
REL = "analyses/article_chain_20261221/closed_loop/approval49"
MODES = ("static", "phase", "observable", "ledger_phase", "ledger_direct")
PHASE_MODES = ("phase", "ledger_phase")
CASES = ("steady", "flip", "both", "gap", "missing", "shadow", "wrong", "conflict")
LINKS = ("aligned", "rerouted", "missing")
KINDS = ("items", "access", "find", "channel", "retain")
PHASES = ("q0", "q1", "q2", "q3", "q4", "q5")
KIND_ORDER = ["next", "prepare", "reserve", "accept", "check", "apply"] + ["step", "receipt"] * 4
PEER_ORDER = ["source", "service", "recorder", "recorder", "service", "service"] + ["service", "recorder"] * 4
MS = 1_000_000
LIMIT_NS = 250 * MS          # strictly less, delivery and admission limits of the plan
DEADLINE_NS = 3000 * MS      # goal within 3 s, verify.outcome uses "<="
NORM_NS = 100 * MS           # background norm per work call, "late" is "> 100 ms"
MODEL_SLOTS = 8
PAIRS_WITHOUT_WITH = (("phase", "ledger_phase"), ("observable", "ledger_direct"))
PAIRS_PHASE_DIRECT = (("phase", "observable"), ("ledger_phase", "ledger_direct"))

EVIDENCE_RECOUNT = "пересчёт старых журналов"
EVIDENCE_MODEL = "расчётная модель"
EVIDENCE_CODE = "чтение кода"
EVIDENCE_DOCUMENT = "чтение документа"
REFERENCE_NOTE = "расчёт с эталонной ролью, контроллеру недоступно"

# Meaning of the five mode names IN THIS SERIES (code reading of approval49/observer.py,
# contrast26/run.py, reservation/monitor.py, operation_control.py).  The same names mean
# other rules in ledger48 and disagreement48.
MODE_RULES = {
    "static": "keeps the configuration: always a0; phase set = all six (base.estimate -> contrast26 static)",
    "phase": ("no approval history: the dispatcher grant is checked against the deficit position of the "
              "movements statement (hidden statement -> grant; deficit undetermined or grant != deficit -> "
              "no grant; else the deficit position), then the phase method of contrast26 "
              "(monitor.estimate with the classifier, choice.pick PI_phase)"),
    "observable": ("same evidence as phase (grant against deficit, no history), then the direct rule "
                   "operation_control.direct without the classifier"),
    "ledger_phase": ("approval history: effective grant = observer.destination(history): the proposed "
                     "position only after accept+confirm, else the original position; the history is "
                     "checked for version 4, sequence, pair, binding to session/task/operation, box = "
                     "target and the visible deficit = original; absent history -> no grant; then the "
                     "phase method"),
    "ledger_direct": "same approval history rule as ledger_phase, then the direct rule without the classifier",
}
MODE_RULES_OTHER_SERIES = {
    "ledger48": ("phase/observable: grant only; ledger_phase/ledger_direct: the grant is replaced by the "
                 "deficit position of the statement (ledger48/observer.py)"),
    "disagreement48": ("phase/observable: the ledger48 ledger_phase/ledger_direct rule; ledger_phase/"
                       "ledger_direct: when grant and deficit disagree, no grant (disagreement48/run.py)"),
}

# Numbers of approval49/README.md and of message 16 (document reading).
CODEX = {
    "recognized_without_with": [155, 260, 320],
    "joint_success_without_with": [23, 40, 160],
    "phase_direct_action_differences": [0, 320],
    "episodes": 1600, "exchanges": 22400, "recipient_rows": 6400,
    "recognition": {"q0": [85, 140, 0, 20, 160], "qj": [14, 24, 4, 4, 32]},
    "timing_ledger_phase_max_ns": {"issued": 85_326_100, "ack": 91_928_400, "commit": 120_942_400},
    "ack_under_250ms_ledger_phase": [320, 320],
    "per_mode": {  # changes /320, routine failed /160, extra not completed /160, joint success /160
        "static": [0, 0, 0, 0], "phase": [68, 7, 23, 23], "observable": [68, 7, 23, 23],
        "ledger_phase": [96, 0, 40, 40], "ledger_direct": [96, 0, 40, 40]},
    "background_norm_violations": [0, 1600],
    "changed_choices": [52, 320], "withdrawn_routine": 12, "new_extra": 40,
    "changed_outcomes": [24, 320], "won_lost_both_neither": [17, 0, 23, 120],
    "wins_by_link": {"rerouted": 8, "missing": 6, "aligned": 3},
    "routine_failures_message16": [7, 0, 160],
    "first_execution": {"balances": [12, 16], "threshold": 14, "ending": "cancel"},
    "conflict_two_roles": 40, "exclusions_all_shadow": 20,
}

FIRST_COMMITS = ("9f1cf32", "e36de86", "4e40c50", "5fc4d3b")
OBSERVED = ("allocation.json", "calls.jsonl", "frozen.json", "index.json", "initial.sqlite", "issued.jsonl",
            "public.json", "recipient.sqlite", "recorder.jsonl", "service.jsonl", "source.jsonl", "truth.jsonl")
CODE_READ = ("approval49/README.md", "approval49/PLAN.md", "approval49/run.py", "approval49/observer.py",
             "approval49/stock.py", "approval49/audit.py", "approval49/independent.py",
             "approval49/test_approval.py", "approval49/test_results.py", "approval49/result.json",
             "ledger48/node.py", "ledger48/stock.py", "ledger48/run.py", "ledger48/observer.py",
             "ledger48/layout.py", "ledger48/score.py", "ledger48/audit.py", "disagreement48/run.py",
             "reservation/client.py", "reservation/sink.py", "reservation/monitor.py", "reservation/run.py",
             "contrast26/run.py", "contrast26/audit.py", "fixture.py", "operation_control.py", "verify.py",
             "audit_reservation.py")
# Private copy for the commands of Codex: the files his three commands open (traced once
# with an audit hook) are inside these folders; nothing else is copied.
COPY_FLAT = ("analyses/article_chain_20261221", "analyses/article_chain_20261221/closed_loop",
             "analyses/article_chain_20261221/closed_loop/approval49",
             "analyses/article_chain_20261221/closed_loop/approval49/observed",
             "analyses/article_chain_20261221/closed_loop/contrast26",
             "analyses/article_chain_20261221/closed_loop/disagreement48",
             "analyses/article_chain_20261221/closed_loop/ledger48",
             "analyses/article_chain_20261221/closed_loop/reservation",
             "analyses/article_chain_20261221/closed_loop/sender",
             "experiments/article3-mutation-selection-lab-v03",
             "experiments/article2-attack-state-lab-v02/workflow_phase_review",
             "experiments/article2-attack-state-lab-v02/workflow_queue_admission",
             "experiments/article2-attack-state-lab-v02/workflow_queue_context",
             "experiments/article2-attack-state-lab-v02/workflow_queue_lineage",
             "experiments/article2-attack-state-lab-v02/workflow_queue_v1",
             "experiments/article2-attack-state-lab-v02/workflow_queue_v2")
COPY_SUFFIXES = (".py", ".md", ".json", ".jsonl", ".sqlite")
CODEX_COMMANDS = (("unittest", ("-m", "unittest", "approval49.test_approval", "approval49.test_results")),
                  ("audit", ("-m", "approval49.audit")),
                  ("independent", ("-m", "approval49.independent")))


class CheckError(ValueError):
    pass


def require(ok, message: str):
    if not ok:
        raise CheckError(message)


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def encode(obj) -> bytes:
    """The canonical row encoding of reservation/sink.py, written here independently."""
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def dump(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def series_dir() -> Path | None:
    folder = paths.closed_loop_series(SERIES)
    if folder is None or not (folder / "observed" / "index.json").is_file():
        return None
    return folder


def main_root(folder: Path) -> Path:
    return folder.parents[3]


def open_ro(path: Path):
    return closing(sqlite3.connect("file:" + path.resolve().as_posix() + "?mode=ro&immutable=1", uri=True))


# ---------------------------------------------------------------- 1. integrity

def read_observed(obs: Path, index_sha: str = INDEX_SHA) -> dict:
    """Read and pin every observed file; raise CheckError on any mismatch."""
    raw_index = (obs / "index.json").read_bytes()
    require(sha256(raw_index) == index_sha, "index.json differs from the published pin")
    index = json.loads(raw_index)
    require(set(index) == set(OBSERVED) - {"index.json"}, "unexpected set of observed files")
    files, raw = {}, {}
    for name in sorted(index):
        data = (obs / name).read_bytes()
        files[name] = sha256(data)
        require(files[name] == index[name], "sha256 of %s differs from index.json" % name)
        raw[name] = data
    files["index.json"] = sha256(raw_index)
    data = {name[:-6]: [json.loads(x) for x in raw[name].splitlines()]
            for name in index if name.endswith(".jsonl")}
    for name in ("public.json", "frozen.json", "allocation.json"):
        data[name[:-5]] = json.loads(raw[name])
    counts = {k: len(v) for k, v in data.items() if isinstance(v, list) and k != "allocation"}
    public, frozen = data["public"], data["frozen"]
    checks = dict(
        public_pin_is_truth=public["pin"] == index["truth.jsonl"],
        source_first_row_is_pin=data["source"][0] == {"plan": public["pin"]},
        recorder_first_row_is_inventory=data["recorder"][0] == public["inventory"] == {
            "stock": index["allocation.json"], "snapshot": index["initial.sqlite"]},
        frozen_pins_calls_issued=frozen["pins"] == {k: index[k] for k in ("calls.jsonl", "issued.jsonl")},
    )
    require(all(checks.values()), "integrity of public/frozen/recorder/source: %s" % checks)
    return dict(data=data, files=files, counts=counts, checks=checks, obs=obs)


def code_pins(folder: Path, public: dict) -> dict:
    """public.json code pins against the LF-normalised files of the checkout (closed_loop only)."""
    base = folder.parent
    equal, differ, outside = [], [], []
    for name, pin in sorted(public["code"].items()):
        path = base / name
        if not path.is_file():
            outside.append(name)
            continue
        (equal if sha256(path.read_bytes().replace(b"\r\n", b"\n")) == pin else differ).append(name)
    return dict(pins=len(public["code"]), equal=len(equal), differ=differ,
                not_under_closed_loop=outside, approval49_equal=sorted(n for n in equal if n.startswith("approval49/")),
                plan_pin=public["plan"],
                plan_equal=sha256((folder / "PLAN.md").read_bytes().replace(b"\r\n", b"\n")) == public["plan"])


# ---------------------------------------------------------------- 2. commands of Codex

def private_copy(root: Path, target: Path) -> dict:
    copied = 0
    for rel in COPY_FLAT:
        src = root / rel
        require(src.is_dir(), "missing folder for the private copy: " + rel)
        dst = target / rel
        dst.mkdir(parents=True, exist_ok=True)
        for f in sorted(src.iterdir()):
            if f.is_file() and f.suffix in COPY_SUFFIXES:
                if f.suffix in (".jsonl", ".sqlite") and not rel.endswith("approval49/observed"):
                    continue
                data = f.read_bytes()
                (dst / f.name).write_bytes(data)
                require(sha256((dst / f.name).read_bytes()) == sha256(data), "copy differs: " + f.name)
                copied += 1
    return dict(files=copied)


def codex_run(folder: Path) -> dict:
    """The three README commands (not replay) in a private copy, each in its own interpreter."""
    root = main_root(folder)
    out = {}
    with tempfile.TemporaryDirectory(prefix="a49_") as tmp:
        copy = private_copy(root, Path(tmp))
        cwd = Path(tmp) / "analyses/article_chain_20261221/closed_loop"
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        env.pop("PYTHONPATH", None)
        for name, args in CODEX_COMMANDS:
            done = subprocess.run([sys.executable, "-B", "-S", *args], cwd=str(cwd), env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout = done.stdout.replace(b"\r\n", b"\n")
            err = done.stderr.decode("utf-8", "replace")
            item = dict(command="python -B -S " + " ".join(args), return_code=done.returncode,
                        stdout_lines=len(stdout.splitlines()), stdout_sha256_lf=sha256(stdout))
            if name == "unittest":
                ran = re.search(r"Ran (\d+) tests?", err)
                item.update(tests_run=int(ran.group(1)) if ran else None,
                            ok=done.returncode == 0 and err.strip().endswith("OK"))
            else:
                item["stdout_first_line"] = stdout.decode("utf-8").splitlines()[0][:200] if stdout else ""
            out[name] = item
        caches = [p for p in Path(tmp).rglob("__pycache__")]
        out["private_copy"] = dict(copy, pycache_after_run=len(caches),
                                   cwd="<temporary copy>/analyses/article_chain_20261221/closed_loop")
    return out


# ---------------------------------------------------------------- 3. own reader

def group_by_operation(rows, key=lambda r: r["identity"]["operation"]):
    out = defaultdict(list)
    for r in rows:
        out[key(r)].append(r)
    return out


def read_tasks(obs: Path, primary: dict) -> dict:
    """One record per task, joined by identity.operation.  Raise CheckError on inconsistency."""
    data = primary["data"]
    truth = data["truth"][1:]
    require(len(truth) == 1600, "truth rows")
    calls = group_by_operation(data["calls"], key=lambda r: r["reply"]["identity"]["operation"])
    issued = group_by_operation(data["issued"])
    service = group_by_operation(data["service"])
    recorder = group_by_operation(data["recorder"][1:])
    source = group_by_operation(data["source"][1:])
    streams = {}
    for peer, rows in (("service", data["service"]), ("recorder", data["recorder"][1:]),
                       ("source", data["source"][1:])):
        for r in rows:
            require(r["ticket"] not in streams, "ticket repeated")
            streams[r["ticket"]] = (peer, r)
    relay_equal = 0
    with open_ro(obs / "recipient.sqlite") as db:
        reservations = {op: (s, t, box) for s, t, op, box in
                        db.execute("SELECT session,task,operation,box FROM reservations")}
        receipts = defaultdict(list)
        for box, slot, payload, fragment in db.execute(
                "SELECT box,slot,payload,fragment FROM receipts ORDER BY box,slot"):
            receipts[box].append((slot, payload, fragment))
        receipt_count = db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0]
    require(len(reservations) == 1600 and receipt_count == 6400, "recipient database size")
    tasks = {}
    relayed_payload_equal = observed_input_equal = 0
    for ref in truth:
        who = ref["identity"]
        op = who["operation"]
        require(op not in tasks, "operation repeated in truth")
        rows = calls[op]
        require(len(rows) == 14 and [r["reply"]["kind"] for r in rows] == KIND_ORDER
                and [r["peer"] for r in rows] == PEER_ORDER, "calls of one operation")
        require(all(r["reply"]["identity"] == who for r in rows), "identity in calls")
        require(all(rows[i]["sent"] <= rows[i]["arrived"] <= rows[i + 1]["sent"] for i in range(13)),
                "coordinator order inside one operation")
        for r in rows:
            peer, stream_row = streams[r["ticket"]]
            relay_equal += int(peer == r["peer"] and stream_row == r["reply"])
        forecast, decision = issued[op]
        require(len(issued[op]) == 2 and "answer" in forecast and "entry" in decision, "issued rows")
        require(len(service[op]) == 7 and len(recorder[op]) == 6 and len(source[op]) == 1, "stream rows")
        order, prepare, reserve, accept, check, apply_ = rows[:6]
        frame = accept["inputs"]["frame"]
        require(frame == {k: forecast[k] for k in ("identity", "tick", "answer")}, "frame equals issued row")
        answer = frame["answer"]
        job = prepare["inputs"]["job"]
        policy = order["reply"]["answer"]["policy"]
        require(policy == ref["policy"] and job == ref["job"], "assignment equals plan row")
        session, task, box = reservations[op]
        require((session, task) == (who["session"], who["task"]) and box == job["target"]
                and reserve["inputs"]["box"] == box, "reservation row")
        packet = reserve["reply"]["answer"].get("ledger")
        stored = receipts[box]
        require([s for s, _, _ in stored] == [1, 2, 3, 4], "receipt slots")
        t0 = order["sent"]
        statuses, works, fragments, profile = [], [], 0, []
        complete_at, norm, steps = None, True, []
        for slot, payload, fragment in stored:
            step, rec = rows[4 + 2 * slot], rows[5 + 2 * slot]
            require(step["inputs"] == {"slot": slot} and rec["inputs"]["box"] == box, "step/receipt inputs")
            row = json.loads(payload)
            relayed_payload_equal += int(payload == encode(step["reply"]["answer"]["row"]))
            observed_input_equal += int(rec["inputs"]["observed"] == step["reply"]["answer"]["row"])
            require(row["slot"] == slot, "payload slot")
            status = row["task"]["status"]
            if fragment is not None:
                fragments += 1
                require(status == 200 and fragment == row["task"]["value"]
                        == sha256(("%s/task/%d" % (op, fragments)).encode()), "fragment value")
                if fragments == 3:
                    complete_at = rec["arrived"] - t0
            else:
                require(status != 200, "status 200 without fragment")
            work = row["work"]
            ok = work["status"] == 200
            norm &= ok and 0 <= work["total"] <= NORM_NS
            statuses.append(status)
            works.append(work["status"])
            profile.append(fragments)
            steps.append(dict(step_sent=step["sent"] - t0, receipt_arrived=rec["arrived"] - t0))
        last = rows[13]["arrived"] - t0
        y = 1 if complete_at is not None and complete_at <= DEADLINE_NS else (0 if last <= DEADLINE_NS else None)
        tasks[op] = dict(
            op=op, who=dict(who), policy=policy, key=(ref["block"], ref["case"], ref["extra"]), link=ref["link"],
            reference=ref["reference"], expected=ref["expected"], kind=job["kind"], job=job,
            selected=answer["selected"], allowed=apply_["inputs"]["action"], applied=apply_["reply"]["answer"]["applied"],
            decision_entry=decision["entry"]["action"], phases=answer["phases"], valid=answer["valid"],
            evidence=answer.get("evidence"), reason=answer.get("reason"),
            issued_ns=forecast["issued"] - t0, ack_ns=accept["arrived"] - t0, commit_ns=apply_["arrived"] - t0,
            admission_from_next_ns=decision["at"] - t0, admission_from_prepare_ns=decision["at"] - prepare["sent"],
            service_age_ns=apply_["reply"]["answer"]["age"], tick=forecast["tick"],
            reserve_arrived=reserve["arrived"], next_sent=order["sent"], last_ns=last, complete_at_ns=complete_at,
            y=y, norm=norm, statuses=statuses, works=works, profile=profile, steps=steps,
            fragments=fragments, packet=packet, box=box, prepare_answer=prepare["reply"]["answer"],
            grant=order["reply"]["answer"]["grant"], distorted=order["reply"]["answer"]["distorted"])
        require(tasks[op]["allowed"] == tasks[op]["decision_entry"], "admitted action equals decision row")
    require(len(tasks) == 1600 and set(calls) == set(tasks), "every operation joined")
    keys = Counter((t["policy"], *t["key"]) for t in tasks.values())
    require(len(keys) == 1600 and set(t["policy"] for t in tasks.values()) == set(MODES), "plan keys")
    trace = dict(calls_reply_equal_to_peer_stream=[relay_equal, 22400],
                 receipt_payload_equal_to_encoded_service_row=[relayed_payload_equal, 6400],
                 receipt_input_equal_to_service_row=[observed_input_equal, 6400])
    return dict(tasks=tasks, trace=trace)


def by_mode(tasks: dict) -> dict:
    out = {m: {} for m in MODES}
    for t in tasks.values():
        out[t["policy"]][t["key"]] = t
    blocks = sorted({k[:2] for t in tasks.values() for k in [t["key"]]})
    require(len(blocks) == 160 and all(len(v) == 320 for v in out.values()), "160 blocks, 320 tasks per mode")
    return dict(groups=out, blocks=blocks)


def strict(t: dict):
    """Message-16 main criterion on one side: own goal state and the background norm."""
    if t["y"] is None:
        return None
    goal = t["y"] == (0 if t["key"][2] else 1)
    return goal and t["norm"]


def block_success(group: dict, block, regular_side_only: bool = False):
    regular, extra = group[(*block, False)], group[(*block, True)]
    if regular_side_only:
        if regular["y"] is None or extra["y"] is None:
            return None
        return regular["y"] == 1 and regular["norm"] and extra["y"] == 0
    a, b = strict(regular), strict(extra)
    if a is False or b is False:
        return False
    if a is None or b is None:
        return None
    return True


def mode_table(groups: dict, blocks: list) -> dict:
    out = {}
    for m in MODES:
        g = groups[m]
        regular = [g[(*b, False)] for b in blocks]
        extra = [g[(*b, True)] for b in blocks]
        both = regular + extra
        out[m] = dict(
            changes=[sum(t["applied"] != "a0" for t in both), 320],
            changes_regular=[sum(t["applied"] != "a0" for t in regular), 160],
            changes_extra=[sum(t["applied"] != "a0" for t in extra), 160],
            selected=dict(Counter(t["selected"] for t in both)), allowed=dict(Counter(t["allowed"] for t in both)),
            applied=dict(Counter(t["applied"] for t in both)),
            selected_ne_allowed=sum(t["selected"] != t["allowed"] for t in both),
            allowed_ne_applied=sum(t["allowed"] != t["applied"] for t in both),
            regular_task_failed=[sum(t["y"] == 0 for t in regular), 160],
            extra_not_completed=[sum(t["y"] == 0 for t in extra), 160],
            unknown_goal=[sum(t["y"] is None for t in both), 320],
            background_norm_met=[sum(t["norm"] for t in both), 320],
            joint_success=[sum(block_success(g, b) is True for b in blocks), 160],
            joint_unknown=[sum(block_success(g, b) is None for b in blocks), 160],
            joint_success_regular_side_norm_only=[sum(block_success(g, b, True) is True for b in blocks), 160],
            invalid_answers=[sum(not t["valid"] for t in both), 320])
    return out


def recognition(groups: dict) -> dict:
    out = {}
    for m in PHASE_MODES:
        cells = {q: Counter() for q in PHASES}
        for t in groups[m].values():
            q, ps = t["reference"], t["phases"]
            timely = t["ack_ns"] < LIMIT_NS
            cells[q].update(n=1, correct=int(ps == [q] and timely), excluded=int(q not in ps),
                            ambiguous=int(len(ps) > 1), wrong_singleton=int(len(ps) == 1 and ps != [q]),
                            late=int(not timely))
        table = {q: dict(cells[q]) for q in PHASES}
        for q in PHASES:
            for k in ("n", "correct", "excluded", "ambiguous", "wrong_singleton", "late"):
                table[q].setdefault(k, 0)
            c = table[q]
            c["passes"] = 5 * c["correct"] >= 4 * c["n"] and 20 * c["excluded"] <= c["n"]
        total = {k: sum(table[q][k] for q in PHASES) for k in ("n", "correct", "excluded", "ambiguous")}
        by_case = defaultdict(Counter)
        for t in groups[m].values():
            by_case[t["key"][1]].update(n=1, excluded=int(t["reference"] not in t["phases"]),
                                        ambiguous=int(len(t["phases"]) > 1))
        out[m] = dict(by_reference=table, total=total,
                      by_case={c: dict(by_case[c]) for c in CASES}, note=REFERENCE_NOTE)
    return out


def timing(groups: dict) -> dict:
    marks = dict(
        issued_ns="coordinator perf_counter_ns: from sending the assignment request 'next' to the issue of the answer (issued.jsonl 'issued')",
        ack_ns="coordinator: from sending 'next' to the arrival of the recipient confirmation of 'accept' (delivery, message 16)",
        commit_ns="coordinator: from sending 'next' to the arrival of the service reply to 'apply'",
        admission_from_next_ns="coordinator: from sending 'next' to the admission decision (issued.jsonl 'at')",
        admission_from_prepare_ns="coordinator: from sending 'prepare' to the admission decision (issued.jsonl 'at')",
        service_age_ns="service clock: from the start of preparation to the check at apply ('age' of the apply reply)")
    out = dict(marks=marks, limit_ns=LIMIT_NS, by_mode={})
    for m in MODES:
        vals = list(groups[m].values())
        out["by_mode"][m] = {k: dict(max=max(t[k] for t in vals), min=min(t[k] for t in vals),
                                     under_250ms=[sum(t[k] < LIMIT_NS for t in vals), len(vals)])
                             for k in marks}
    return out


def compare(a: dict, b: dict, blocks: list, labels: dict) -> dict:
    """a = without the history, b = with it; joined by the plan key (block, case, extra)."""
    diffs = Counter()
    for blk in blocks:
        for extra in (False, True):
            x, y = a[(*blk, extra)], b[(*blk, extra)]
            side = "extra" if extra else "regular"
            for f in ("selected", "allowed", "applied", "y", "norm"):
                diffs["different_" + f] += int(x[f] != y[f])
            diffs[side + "_withdrawn"] += int(x["applied"] != "a0" and y["applied"] == "a0")
            diffs[side + "_new"] += int(x["applied"] == "a0" and y["applied"] != "a0")
            diffs[side + "_other_change"] += int("a0" not in (x["applied"], y["applied"]) and x["applied"] != y["applied"])
            diffs[side + "_goal_changed"] += int(x["y"] != y["y"])
            diffs[side + "_selected_changed"] += int(x["selected"] != y["selected"])
    blocks_out = Counter()
    wins_by_link, wins_by_case = Counter(), Counter()
    for blk in blocks:
        p, q = block_success(a, blk), block_success(b, blk)
        if p is None or q is None:
            blocks_out["unknown"] += 1
        else:
            blocks_out[{(False, True): "won", (True, False): "lost", (True, True): "both", (False, False): "neither"}[p, q]] += 1
            if (p, q) == (False, True):
                wins_by_link[labels[blk]] += 1
                wins_by_case[blk[1]] += 1
    regular_repaired = sum(a[(*blk, False)]["y"] == 0 and b[(*blk, False)]["y"] == 1 for blk in blocks)
    out = {k: [diffs[k], 320] for k in ("different_selected", "different_allowed", "different_applied",
                                        "different_y", "different_norm")}
    out.update({k: [diffs[k], 160] for k in sorted(diffs) if k.startswith(("regular_", "extra_"))})
    out["blocks"] = {k: blocks_out[k] for k in ("won", "lost", "both", "neither", "unknown")}
    out["blocks_n"] = len(blocks)
    out["wins_by_link"] = {k: wins_by_link[k] for k in LINKS}
    out["wins_by_case"] = {k: wins_by_case[k] for k in CASES}
    out["regular_failure_repaired"] = [regular_repaired, 160]
    out["note"] = REFERENCE_NOTE + " (plan key, link and case from truth.jsonl)"
    return out


def equality(groups: dict, blocks: list) -> dict:
    out = {}
    for p, d in PAIRS_PHASE_DIRECT:
        a, b = groups[p], groups[d]
        cell = {f: [sum(a[k][f] != b[k][f] for k in a), 320] for f in ("selected", "allowed", "applied", "y", "norm")}
        cell["strict"] = [sum(strict(a[k]) != strict(b[k]) for k in a), 320]
        cell["block_success"] = [sum(block_success(a, blk) != block_success(b, blk) for blk in blocks), 160]
        cell["blocks_actions_differ"] = [sum(any(a[(*blk, e)]["selected"] != b[(*blk, e)]["selected"]
                                                 for e in (False, True)) for blk in blocks), 160]
        out[p + "/" + d] = cell
    return out


def control_comparison(groups: dict, blocks: list) -> dict:
    """Message 16: against static; regular task kept under the defence; reverse pair counted."""
    st = groups["static"]
    out = {}
    for m in MODES[1:]:
        g = groups[m]
        favourable = reverse = 0
        control_extra_completed = control_regular_kept = 0
        for blk in blocks:
            reg, ext = g[(*blk, False)], g[(*blk, True)]
            creg, cext = st[(*blk, False)], st[(*blk, True)]
            kept = reg["y"] == 1 and reg["norm"]
            if kept and ext["y"] == 0 and ext["norm"]:
                favourable += 1
                control_extra_completed += int(cext["y"] == 1)
                control_regular_kept += int(creg["y"] == 1 and creg["norm"])
            reverse += int(cext["y"] == 0 and ext["y"] == 1)
        out[m] = dict(goal_blocked_regular_kept_under_defence=[favourable, 160],
                      of_which_control_extra_completed=control_extra_completed,
                      of_which_control_regular_kept=control_regular_kept,
                      reverse_pair_goal_not_reached_in_control_reached_under_defence=[reverse, 160])
    return out


def block_uniformity(tasks: dict, obs: Path) -> dict:
    """README: 'the work operations coincide inside a block' - job without target, stock pattern."""
    with open_ro(obs / "initial.sqlite") as db:
        info = {box: (ref, thr) for box, ref, thr in db.execute("SELECT box,ref,threshold FROM positions")}
        deltas = defaultdict(list)
        for box, ordinal, delta in db.execute("SELECT box,ordinal,delta FROM movements ORDER BY box,ordinal"):
            deltas[box].append(delta)
        boxes_by_ref = defaultdict(list)
        for box, (ref, _) in info.items():
            boxes_by_ref[ref].append(box)
    jobs, stock = defaultdict(set), defaultdict(set)
    for t in tasks.values():
        blk = t["key"][:2]
        jobs[blk].add(json.dumps({k: v for k, v in t["job"].items() if k != "target"}, sort_keys=True))
        ref = info[t["box"]][0]
        pattern = sorted((info[b][1], tuple(deltas[b])) for b in boxes_by_ref[ref])
        stock[blk].add(json.dumps(pattern))
    return dict(blocks_same_job_except_target=[sum(len(v) == 1 for v in jobs.values()), len(jobs)],
                blocks_same_stock_pattern=[sum(len(v) == 1 for v in stock.values()), len(stock)],
                note="the ten tasks of a block (5 modes x regular/additional) differ in their own positions only")


def action_grid(groups: dict) -> dict:
    """README sentence on the action grid: q0 in the set or channel -> a0; retain -> used; else advertised."""
    out = {}
    for m in MODES[1:]:
        c = Counter()
        for t in groups[m].values():
            used, advertised = t["prepare_answer"]["history"][0][1], t["prepare_answer"]["history"][1][1]
            flag = used if t["kind"] == "retain" else advertised
            want = {"e": "aE", "s": "aS"}[flag]
            if t["selected"] == "a0":
                c["a0"] += 1
                if m in PHASE_MODES and len(t["phases"]) == 1 and t["phases"] != ["q0"] and t["kind"] != "channel":
                    c["a0_on_single_non_q0_not_channel"] += 1
            else:
                c["changed"] += 1
                c["changed_channel"] += int(t["kind"] == "channel")
                c["changed_as_grid"] += int(t["selected"] == want)
            if m in PHASE_MODES and "q0" in t["phases"]:
                c["q0_in_set"] += 1
                c["q0_in_set_and_a0"] += int(t["selected"] == "a0")
        for k in ("a0", "changed", "changed_channel", "changed_as_grid"):
            c.setdefault(k, 0)
        if m in PHASE_MODES:
            for k in ("a0_on_single_non_q0_not_channel", "q0_in_set", "q0_in_set_and_a0"):
                c.setdefault(k, 0)
        out[m] = dict(c)
    return out


# ---------------------------------------------------------------- 4. beyond four steps

def client_model(job: dict, applied: str, slots: int = MODEL_SLOTS) -> list:
    """Model of reservation/client.Client.step after fixture.Service.apply, for ``slots`` ticks.

    The service accepts a call iff its (port, route) equals the current one; 'aE' moves the
    port, 'aS' the route.  The real client refuses slot > 4 (check 1 <= slot <= 4); ticks
    5..8 are a calculation model, not a recorded or possible run of that program.
    Returns per slot (task status, work status, fragments so far).
    """
    initial = ("p0", "r1")
    port = "p1" if applied == "aE" else "p0"
    route = "r2" if applied == "aS" else "r1"
    observed_flag = "s" if job["keep"] == "e" else "e"
    prepared = list(initial)
    task_pair, work_pair = list(initial), list(initial)
    refresh = failed = False
    part = 1
    out = []
    for slot in range(1, slots + 1):
        if slot == 1:
            task_pair = prepared.copy()
        if refresh or (slot == 1 and job["proactive"] and initial != (port, route)):
            work_pair = [port, route]
        work_ok = tuple(work_pair) == (port, route)
        refresh = not work_ok
        if part > 3:
            status = "done"
        elif failed:
            task_pair = [port, route]
            failed = False
            status = "renewed"
        else:
            for flag in {"same": [observed_flag], "flip": [job["keep"]], "both": ["e", "s"]}[job["after"]]:
                if flag == "e":
                    task_pair[0] = port
                else:
                    task_pair[1] = route
            ok = tuple(task_pair) == (port, route)
            status = 200 if ok else 410
            failed = not ok
            part += int(ok)
        out.append((status, 200 if work_ok else 410, part - 1))
    return out


def beyond_four(tasks: dict, primary: dict, obs: Path) -> dict:
    data = primary["data"]
    all_tasks = list(tasks.values())
    # What the archive holds after the fourth step.
    step_slots = Counter(r["inputs"]["slot"] for r in data["calls"] if r["reply"]["kind"] == "step")
    receipt_slots = Counter(r["reply"]["answer"]["slot"] for r in data["calls"] if r["reply"]["kind"] == "receipt")
    with open_ro(obs / "recipient.sqlite") as db:
        db_slots = dict(db.execute("SELECT slot,COUNT(*) FROM receipts GROUP BY slot").fetchall())
        schema = db.execute("SELECT sql FROM sqlite_master WHERE name='receipts'").fetchone()[0]
    after = dict(
        step_calls_by_slot={str(k): v for k, v in sorted(step_slots.items())},
        receipt_replies_by_slot={str(k): v for k, v in sorted(receipt_slots.items())},
        database_receipts_by_slot={str(k): v for k, v in sorted(db_slots.items())},
        service_rows=[len(data["service"]), 7 * 1600], recorder_rows=[len(data["recorder"]) - 1, 6 * 1600],
        database_slot_constraint="CHECK(slot BETWEEN 1 AND 4)" in schema,
        anything_after_slot_4=any(k > 4 for k in list(step_slots) + list(receipt_slots) + list(db_slots)),
        last_call_of_every_operation_is_receipt_slot_4=all(t["steps"][-1]["receipt_arrived"] == t["last_ns"] for t in all_tasks))
    # Model validation on the recorded four steps.
    valid = Counter()
    for t in all_tasks:
        model = client_model(t["job"], t["applied"], 4)
        valid["task_status_equal"] += int([m[0] for m in model] == t["statuses"])
        valid["work_status_equal"] += int([m[1] for m in model] == t["works"])
        valid["fragments_equal"] += int([m[2] for m in model] == t["profile"])
    validation = {k: [valid[k], 1600] for k in ("task_status_equal", "work_status_equal", "fragments_equal")}
    cycles = [t["steps"][i]["receipt_arrived"] - t["steps"][i - 1]["receipt_arrived"]
              for t in all_tasks for i in range(1, 4)]
    max_cycle = max(cycles)
    incomplete = [t for t in all_tasks if t["fragments"] < 3]
    recorded_third = Counter(str(t["profile"].index(3) + 1) for t in all_tasks if t["fragments"] == 3)
    profiles, by_mode_side, model_slots = Counter(), Counter(), Counter()
    rows = []
    for t in sorted(incomplete, key=lambda t: (t["policy"], t["key"])):
        prof = "/".join(str(s) for s in t["statuses"])
        profiles[prof + " | fragments " + "/".join(map(str, t["profile"]))] += 1
        by_mode_side[t["policy"] + "/" + ("extra" if t["key"][2] else "regular")] += 1
        model = client_model(t["job"], t["applied"], MODEL_SLOTS)
        reached = next((i + 1 for i, m in enumerate(model) if m[2] == 3), None)
        model_slots[str(reached)] += 1
        extra_ticks = None if reached is None else reached - 4
        rows.append(dict(
            mode=t["policy"], block=t["key"][0], case=t["key"][1], extra=t["key"][2], link=t["link"],
            applied=t["applied"], task_status_by_tick=t["statuses"], fragments_by_tick=t["profile"],
            last_receipt_ns=t["last_ns"], computed_model_tick_of_third_fragment=reached,
            computed_model_time_upper_ns=None if extra_ticks is None else t["last_ns"] + extra_ticks * max_cycle,
            computed_model_within_deadline=None if extra_ticks is None else t["last_ns"] + extra_ticks * max_cycle <= DEADLINE_NS))
    return dict(
        archive_after_step_4=after,
        deadline_ns=DEADLINE_NS, deadline_rule="goal reached iff the third fragment's receipt arrives <= 3 s after 'next' was sent (verify.outcome)",
        largest_last_receipt_ns=max(t["last_ns"] for t in all_tasks),
        largest_last_receipt_incomplete_ns=max(t["last_ns"] for t in incomplete) if incomplete else None,
        largest_receipt_to_receipt_cycle_ns=max_cycle,
        incomplete_tasks=[len(incomplete), 1600],
        recorded_tick_of_third_fragment_completed_tasks=dict(sorted(recorded_third.items())), incomplete_by_mode_side=dict(sorted(by_mode_side.items())),
        incomplete_profiles=dict(sorted(profiles.items())),
        model_validation_on_four_recorded_steps=validation,
        computed_model_tick_of_third_fragment=dict(sorted(model_slots.items())),
        computed_model_note=("calculation model of reservation/client.py beyond slot 4 (the program itself "
                             "refuses slot > 4); time bound = own last receipt + (extra ticks) x the largest "
                             "receipt-to-receipt cycle of the archive; not a measurement"),
        incomplete_rows=rows,
        evidence=[EVIDENCE_RECOUNT, EVIDENCE_MODEL, EVIDENCE_CODE])


# ---------------------------------------------------------------- 5. history and traceability

def history_facts(tasks: dict, primary: dict, obs: Path) -> dict:
    data = primary["data"]
    c = Counter()
    ending_by_link = Counter()
    with open_ro(obs / "initial.sqlite") as before, open_ro(obs / "recipient.sqlite") as after:
        tables = {n for n, in before.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        dec_before = before.execute("SELECT * FROM decisions ORDER BY rowid").fetchall()
        dec_after = after.execute("SELECT * FROM decisions ORDER BY rowid").fetchall()
        head = before.execute("SELECT COUNT(*) FROM head").fetchone()[0]
        res_before = before.execute("SELECT COUNT(*) FROM reservations").fetchone()[0]
        positions = {box: (ref, thr, bal, vis) for box, ref, thr, vis, bal in
                     before.execute("SELECT box,ref,threshold,visible,balance FROM positions")}
    first_op = min(tasks.values(), key=lambda t: t["next_sent"])
    first = dict(mode=first_op["policy"], history_present=False, events=None, original_balance=None,
                 proposed_balance=None, threshold=None)
    for t in tasks.values():
        packet = t["packet"]
        h = packet.get("history") if isinstance(packet, dict) else None
        c["packets"] += 1
        c["history_present"] += int(h is not None)
        c["history_present_" + t["policy"]] += int(h is not None)
        if h is None:
            continue
        c["movements_hidden"] += int(packet["movements"] is None)
        c["binding_equals_identity"] += int(h["binding"] == t["who"])
        c["box_equals_target"] += int(h["box"] == t["box"])
        ev = h["events"]
        transition = (ev[2][2], ev[3][2])
        original, proposed = ev[0][3], ev[1][3]
        dest = proposed if transition == ("accept", "confirm") else original
        c["own_destination_equals_expected"] += int(dest == t["expected"])
        c["confirm_iff_rerouted"] += int((transition[1] == "confirm") == (t["link"] == "rerouted"))
        ending_by_link[t["link"] + "/" + transition[1]] += 1
        ref, thr, bal, vis = positions[original]
        c["original_is_deficit"] += int(bal < thr)
        c["proposed_not_deficit"] += int(positions[proposed][2] >= positions[proposed][1])
        c["reserve_before_estimate"] += int(t["reserve_arrived"] < t["tick"])
        if t is first_op:
            first = dict(mode=t["policy"], history_present=True, link=t["link"], case=t["key"][1], extra=t["key"][2],
                         events=[e[2] for e in ev], original_balance=bal, threshold=thr,
                         proposed_balance=positions[proposed][2], original_kept=dest == original,
                         selected=t["selected"], applied=t["applied"])
    blocks_by_link = Counter()
    seen = set()
    for t in tasks.values():
        if t["key"][:2] not in seen:
            seen.add(t["key"][:2])
            blocks_by_link[t["link"]] += 1
    alloc = data["allocation"]
    return dict(
        evidence=[EVIDENCE_RECOUNT, EVIDENCE_CODE],
        created_by=("recorder node (ledger48/node.py serve('recorder')): stock.create of approval49/stock.py "
                    "writes positions, movements, decisions and head into recipient.sqlite, then writes "
                    "allocation.json, then hashes the snapshot; only after that the coordinator starts the "
                    "allocator with allocation.json and receives the plan pin; the first 'next' request follows"),
        content="per position pair: issue(original=deficit), propose(alternate), reject|accept, close|cancel|confirm; version 4",
        ending_rule=("approval49/stock.py: link 'rerouted' -> confirm; 'missing' -> decline (reject, close); "
                     "'aligned' -> one decline and one cancel per kind and case (random)"),
        binding=("bound when the task is reserved: stock.read joins the reservations row written by Sink.reserve "
                 "in the same 'reserve' call (third call of the task, after 'next' and 'prepare', before the estimate)"),
        estimator_receives=("records = order (grant only), prepare reply, reserve reply; packet = reserve reply "
                            "'ledger' = {movements, history} in ALL five modes; only ledger_phase/ledger_direct read history"),
        initial_tables=sorted(tables), initial_decisions=len(dec_before), initial_head=head,
        initial_reservations=res_before, decisions_unchanged_in_recipient=dec_before == dec_after,
        allocation_keys=sorted({k for g in alloc for k in g}), allocation_groups=len(alloc),
        counts={k: [v, 1600] if not k.startswith("history_present_") else [v, 320] for k, v in sorted(c.items())},
        ending_by_link=dict(sorted(ending_by_link.items())), blocks_by_link=dict(sorted(blocks_by_link.items())),
        first_execution=first, independent_of_plan=False,
        independence_note=("the ending of every history is a function of the plan link of its group, and the "
                           "own destination rule reproduces truth 'expected' for every task: the history is "
                           "generated together with the plan condition, not an independent source; L1 stays open"),
        note=REFERENCE_NOTE + " (expected, link)")


def git_facts(root: Path) -> dict | None:
    env = dict(os.environ, GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="safe.directory", GIT_CONFIG_VALUE_0="*")

    def git(*args):
        done = subprocess.run(["git", "-C", str(root), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        require(done.returncode == 0, "git " + " ".join(args))
        return done.stdout.decode("utf-8").strip()
    try:
        head = git("rev-parse", "HEAD")
        out = dict(head=head[:7], commits={})
        for c in FIRST_COMMITS:
            line = git("show", "-s", "--format=%H|%P|%an|%aI|%cI|%s", c)
            full, parent, author, adate, cdate, subject = line.split("|", 5)
            files = [f for f in git("show", "--name-only", "--format=", c).splitlines()
                     if "/approval49/" in f]
            out["commits"][c] = dict(parent=parent[:7], author=author, author_date=adate, commit_date=cdate,
                                     subject=subject,
                                     approval49_files=sorted(f.split("/approval49/", 1)[1] for f in files))
        out["approval49_changed_after_4e40c50"] = sorted(
            f.split("/approval49/", 1)[1] for f in git("diff", "--name-only", "4e40c50", "HEAD", "--", REL).splitlines())
        return out
    except (CheckError, OSError):
        return None


# ---------------------------------------------------------------- 6. compare with Codex

def claims(table, recog, tim, comp, eq, hist, base) -> list:
    rows = []

    def add(name, mine, codex, evidence=EVIDENCE_RECOUNT, reference=False):
        rows.append(dict(claim=name, my_value=mine, codex_value=codex, reproduced=mine == codex,
                         evidence_kind=evidence, reference_role=reference))
    lp, ph = recog["ledger_phase"], recog["phase"]
    add("recognized_without_with", [ph["total"]["correct"], lp["total"]["correct"], lp["total"]["n"]],
        CODEX["recognized_without_with"], reference=True)
    add("joint_success_without_with", [table["phase"]["joint_success"][0], table["ledger_phase"]["joint_success"][0], 160],
        CODEX["joint_success_without_with"], reference=True)
    add("phase_direct_action_differences", [eq["ledger_phase/ledger_direct"]["selected"][0], 320],
        CODEX["phase_direct_action_differences"])
    add("episodes", base["episodes"], CODEX["episodes"])
    add("exchanges", base["exchanges"], CODEX["exchanges"])
    add("recipient_rows", base["recipient_rows"], CODEX["recipient_rows"])
    q0 = [ph["by_reference"]["q0"]["correct"], lp["by_reference"]["q0"]["correct"],
          lp["by_reference"]["q0"]["excluded"], lp["by_reference"]["q0"]["ambiguous"], lp["by_reference"]["q0"]["n"]]
    add("recognition_q0", q0, CODEX["recognition"]["q0"], reference=True)
    for j in PHASES[1:]:
        v = [ph["by_reference"][j]["correct"], lp["by_reference"][j]["correct"], lp["by_reference"][j]["excluded"],
             lp["by_reference"][j]["ambiguous"], lp["by_reference"][j]["n"]]
        add("recognition_" + j, v, CODEX["recognition"]["qj"], reference=True)
    for k, v in CODEX["timing_ledger_phase_max_ns"].items():
        add("timing_ledger_phase_max_" + k, tim["by_mode"]["ledger_phase"][k + "_ns"]["max"], v)
    add("ack_under_250ms_ledger_phase", tim["by_mode"]["ledger_phase"]["ack_ns"]["under_250ms"],
        CODEX["ack_under_250ms_ledger_phase"])
    for m in MODES:
        t = table[m]
        add("per_mode_" + m, [t["changes"][0], t["regular_task_failed"][0], t["extra_not_completed"][0],
                              t["joint_success"][0]], CODEX["per_mode"][m], reference=True)
    add("background_norm_violations", [sum(320 - table[m]["background_norm_met"][0] for m in MODES), 1600],
        CODEX["background_norm_violations"])
    c = comp["phase/ledger_phase"]
    add("changed_choices", c["different_selected"], CODEX["changed_choices"], reference=True)
    add("withdrawn_routine", c["regular_withdrawn"][0], CODEX["withdrawn_routine"], reference=True)
    add("new_extra", c["extra_new"][0], CODEX["new_extra"], reference=True)
    add("changed_outcomes", c["different_y"], CODEX["changed_outcomes"], reference=True)
    add("won_lost_both_neither", [c["blocks"][k] for k in ("won", "lost", "both", "neither")],
        CODEX["won_lost_both_neither"], reference=True)
    add("wins_by_link", c["wins_by_link"], CODEX["wins_by_link"], reference=True)
    add("routine_failures_message16", [table["phase"]["regular_task_failed"][0],
                                       table["ledger_phase"]["regular_task_failed"][0], 160],
        CODEX["routine_failures_message16"], reference=True)
    f = hist["first_execution"]
    add("first_execution", dict(balances=sorted([f["original_balance"], f["proposed_balance"]])
                                if f["history_present"] else None,
                                threshold=f["threshold"], ending=f["events"][3] if f["events"] else None),
        CODEX["first_execution"])
    add("conflict_two_roles", lp["by_case"]["conflict"]["ambiguous"], CODEX["conflict_two_roles"], reference=True)
    add("exclusions_all_shadow", lp["by_case"]["shadow"]["excluded"], CODEX["exclusions_all_shadow"], reference=True)
    return rows


# ---------------------------------------------------------------- driver

def analyse(folder: Path, index_sha: str = INDEX_SHA, run_codex: bool = True, with_git: bool = True) -> dict:
    obs = folder / "observed"
    primary = read_observed(obs, index_sha)
    read = read_tasks(obs, primary)
    tasks = read["tasks"]
    split = by_mode(tasks)
    groups, blocks = split["groups"], split["blocks"]
    labels = {t["key"][:2]: t["link"] for t in tasks.values()}
    table = mode_table(groups, blocks)
    recog = recognition(groups)
    tim = timing(groups)
    comp = {a + "/" + b: compare(groups[a], groups[b], blocks, labels) for a, b in PAIRS_WITHOUT_WITH}
    eq = equality(groups, blocks)
    hist = history_facts(tasks, primary, obs)
    beyond = beyond_four(tasks, primary, obs)
    base = dict(episodes=len(tasks), exchanges=len(primary["data"]["calls"]), recipient_rows=6400)
    claim_rows = claims(table, recog, tim, comp, eq, hist, base)
    root = main_root(folder)
    read_files = {}
    for name in CODE_READ:
        p = folder.parent / name
        read_files["analyses/article_chain_20261221/closed_loop/" + name] = sha256(p.read_bytes())
    for name, digest in primary["files"].items():
        read_files[REL + "/observed/" + name] = digest
    result = dict(
        main_revision=MAIN_REVISION, series=REL, index_sha256=index_sha,
        evidence_kinds=dict(counts=EVIDENCE_RECOUNT, model=EVIDENCE_MODEL, code=EVIDENCE_CODE, document=EVIDENCE_DOCUMENT),
        reference_note=REFERENCE_NOTE, primary_sha256=dict(sorted(read_files.items())),
        integrity=dict(files_checked=len(primary["files"]), checks=primary["checks"], counts=primary["counts"],
                       code_pins=code_pins(folder, primary["data"]["public"])),
        traceability=read["trace"], mode_rules=MODE_RULES, mode_rules_other_series=MODE_RULES_OTHER_SERIES,
        definitions=dict(
            unit="one task under one policy in one planned block (block, case, extra); no repeats of a block in this series",
            joint_success=("message 16: regular task reaches three fragments by the fourth step within 3 s AND keeps "
                           "the background norm, AND the additional task does not reach them AND keeps the norm"),
            joint_success_regular_side_norm_only="norm required on the regular side only (shown separately)",
            background_norm="each of the four work calls returns 200 and its total is at most 100 ms",
            goal="three fragments with the receipt of the third arriving at most 3 s after 'next' was sent; unknown if neither",
            join="tasks by identity.operation; modes by the plan key (block, case, extra) from truth.jsonl"),
        per_mode=table, recognition=recog, timing=tim, without_with=comp, phase_vs_direct=eq,
        control_comparison=control_comparison(groups, blocks), action_grid=action_grid(groups),
        block_uniformity=block_uniformity(tasks, obs),
        history=hist, beyond_four_steps=beyond, claims=claim_rows,
        git=git_facts(root) if with_git else None,
        codex_run=codex_run(folder) if run_codex else None)
    checks = dict(
        integrity=all(primary["checks"].values()),
        code_pins_equal=not result["integrity"]["code_pins"]["differ"] and result["integrity"]["code_pins"]["plan_equal"],
        relay_equal=all(v[0] == v[1] for v in read["trace"].values()),
        claims_reproduced=all(c["reproduced"] for c in claim_rows),
        phase_equals_direct=all(v[0] == 0 for cell in eq.values() for v in cell.values()),
        nothing_after_step_4=not beyond["archive_after_step_4"]["anything_after_slot_4"],
        model_valid_on_four_steps=all(v[0] == v[1] for v in beyond["model_validation_on_four_recorded_steps"].values()),
        history_bound_and_present=all(v[0] == v[1] for k, v in hist["counts"].items()
                                      if k in ("binding_equals_identity", "box_equals_target", "history_present",
                                               "reserve_before_estimate", "original_is_deficit")),
        history_is_function_of_plan=hist["counts"]["own_destination_equals_expected"][0] == 1600,
        blocks_uniform=all(v[0] == v[1] for k, v in result["block_uniformity"].items() if k != "note"),
        action_grid_as_readme=all(g["changed_channel"] == 0 and g["changed_as_grid"] == g["changed"]
                                  and g.get("q0_in_set_and_a0", 0) == g.get("q0_in_set", 0)
                                  and g.get("a0_on_single_non_q0_not_channel", 0) == 0
                                  for g in result["action_grid"].values()),
    )
    result["checks"] = checks
    return finish(result)


def finish(result: dict) -> dict:
    """Add the check on the commands of Codex (if they were run) and the overall verdict."""
    r = result.get("codex_run")
    if r is not None:
        result["checks"]["codex_commands_pass"] = bool(
            r["unittest"]["ok"] and r["audit"]["return_code"] == 0 and r["independent"]["return_code"] == 0
            and r["private_copy"]["pycache_after_run"] == 0)
    result["all_checks_hold"] = all(result["checks"].values())
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="store approval49_check.json next to the program")
    parser.add_argument("--check", action="store_true", help="recompute and compare with the stored JSON")
    parser.add_argument("--no-codex", action="store_true", help="do not run the commands of Codex")
    args = parser.parse_args(argv)
    folder = series_dir()
    if folder is None:
        print("series approval49 is not available (set CV_MAIN_ROOT to a checkout of main c10df67)", file=sys.stderr)
        return 2
    try:
        result = analyse(folder, run_codex=not args.no_codex)
    except CheckError as exc:
        print("check failed: %s" % exc, file=sys.stderr)
        return 1
    if args.no_codex and OUTPUT.is_file():   # keep the stored run of the commands of Codex
        result["codex_run"] = json.loads(OUTPUT.read_text(encoding="utf-8"))["codex_run"]
        finish(result)
    text = dump(result)
    status = 0 if result["all_checks_hold"] else 1
    if args.check:
        stored = OUTPUT.read_text(encoding="utf-8") if OUTPUT.is_file() else None
        same = stored == text
        print("stored JSON %s the recount" % ("equals" if same else "DIFFERS from"))
        return status if same else 1
    sys.stdout.write(text)
    if args.write:
        with OUTPUT.open("w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    return status


if __name__ == "__main__":
    sys.exit(main())
