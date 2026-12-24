"""Stand 3.3: which facts each node records itself, and which cross-node links can be checked by key.

Evidence kind: "расчёт по старым записям" on the saved run controls_run_v33/controls-3500 (one computer,
127.0.0.1, Windows; a check of programs, not an experiment).  Standard library only; the journals are read
as data, no stand module is imported.

Pinned input (also written into the output JSON):
    stand v3.3 and its saved run       commit ef1fc85b365710eb39a2e8fa834b7a34492de880
                                       analyses/claude_validation/common/stand/controls_run_v33/controls-3500
    (controls_run_v33/controls-3500/evaluation.json differs between 1e4e4fb and ef1fc85b; the numbers of
    REGISTRATION_READINESS.md are those of ef1fc85b)

Two ways to run (identical output):
    python -I -X utf8 -B readiness33.py --from-git <repository> --out readiness33.json
        extracts the pinned commit with `git archive` into a temporary directory, checks the commit id,
        computes, and removes the temporary directory.  On a file system without ownership (exFAT) give git
        the safe.directory override in the environment
        (GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0='*').
    python -I -X utf8 -B readiness33.py <controls_run_v33/controls-3500> --out readiness33.json
"""
import argparse
import hashlib
import json
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

STAND_COMMIT = "ef1fc85b365710eb39a2e8fa834b7a34492de880"
RUN_PATH = "analyses/claude_validation/common/stand/controls_run_v33/controls-3500"


def _git(repo, *args, binary=False):
    cmd = ["git", "-C", str(repo), "-c", "core.longpaths=true", *args]
    out = subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return out.stdout if binary else out.stdout.decode("utf-8").strip()


def from_git(repo, tmp):
    full = _git(repo, "rev-parse", "--verify", STAND_COMMIT + "^{commit}")
    if full != STAND_COMMIT:
        raise SystemExit(f"pinned commit {STAND_COMMIT} resolves to {full}")
    tar = Path(tmp) / ".archive.tar"
    tar.write_bytes(_git(repo, "archive", "--format=tar", STAND_COMMIT, "--", RUN_PATH, binary=True))
    with tarfile.open(tar) as t:
        t.extractall(tmp, filter="data")
    tar.unlink()
    return Path(tmp) / RUN_PATH


def input_hashes(run):
    return {p.relative_to(run).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(run.rglob("*")) if p.is_file()}


def load(d):
    J = {}
    for p in sorted((d / "journals").glob("*.jsonl")):
        J[p.name] = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]
    return J


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("run", type=Path, nargs="?")
    ap.add_argument("--from-git", type=Path, metavar="REPOSITORY",
                    help="extract the pinned commit with git archive into a temporary directory")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    if bool(a.run) == bool(a.from_git):
        ap.error("give either the run directory or --from-git")
    tmp = tempfile.mkdtemp(prefix="readiness33-") if a.from_git else None
    try:
        if tmp:
            a.run = from_git(a.from_git, tmp)
        return compute(a)
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def compute(a):
    J = load(a.run)
    scen = json.loads((a.run / "scenario.json").read_text(encoding="utf-8"))
    by_role = defaultdict(list)
    inv = {}
    for name, recs in J.items():
        st = recs[0]
        role = st["role"]
        by_role[role].append((name, recs))
        clocks = st.get("clocks") or {}
        inv[name] = dict(
            role=role, clock_id=st["clock_id"], records=len(recs), host_label=st.get("host_label"),
            journal_format=st.get("journal_format"),
            monotonic=(clocks.get("monotonic") or {}).get("implementation"),
            monotonic_resolution_ns=(clocks.get("monotonic") or {}).get("resolution_ns"),
            perf_counter=(clocks.get("perf_counter") or {}).get("implementation"),
            events=dict(Counter(r["event"] for r in recs)),
            last_event=recs[-1]["event"],
            # same time source?  offsets between the readings of one record, per process
            wall_minus_perf_ms_median=round(statistics.median((r["wall_utc_ns"] - r["perf_ns"]) / 1e6 for r in recs), 1),
            wall_minus_perf_ms_min_max=[round(min((r["wall_utc_ns"] - r["perf_ns"]) / 1e6 for r in recs), 1),
                                        round(max((r["wall_utc_ns"] - r["perf_ns"]) / 1e6 for r in recs), 1)],
            mono_minus_perf_ms_median=round(statistics.median((r["mono_ns"] - r["perf_ns"]) / 1e6 for r in recs), 1))
    coord = J["coordinator.jsonl"]
    meter = [r for _, recs in by_role["meter"] for r in recs]
    service = [r for _, recs in by_role["service"] for r in recs]
    recips = {recs[0]["clock_id"]: recs for _, recs in by_role["recipient"]}
    clients = {recs[0]["clock_id"]: recs for _, recs in by_role["client"]}

    # declared blocks and their faults
    blocks = {}
    for r in coord:
        if r["event"] == "declare_block":
            blocks[r["block"]] = dict(control=r["control"], order=r["order"], faults=[], restarts=0)
    for r in coord:
        if r["event"] == "fault_injected":
            blocks[r["block"]]["faults"].append(r["kind"])
        if r["event"] == "restart_planned":
            blocks[r["block"]]["restarts"] += 1
    notes = {b["control"]: b.get("note", "") for b in scen["blocks"]}
    for b in blocks.values():
        b["scenario_note"] = notes.get(b["control"], "")

    links = {}
    # L1 service answer <-> meter request answered ok, by request_id
    answers = Counter(r["request_id"] for r in service if r["event"] == "answer")
    reqs = [r for r in meter if r["event"] in ("request", "request_outside_window")]
    ok = [r for r in reqs if r["status"] == "ok"]
    links["service_answer_for_meter_ok_request"] = dict(
        ok_requests=len(ok), with_exactly_one_answer=sum(answers[r["request_id"]] == 1 for r in ok),
        answers_without_meter_record=sum(1 for k in answers if k not in {r["request_id"] for r in reqs}),
        service_record_has_operation_key=any("operation" in r for r in service if r["event"] == "answer"),
        service_records_acceptance=any(r["event"] in ("accept", "received") for r in service))
    # L2/L3 client answer -> recipient record named by (recipient_clock_id, ack_seq); -> own send
    kind = {("attempt", 200): "part", ("attempt", 410): "refusal", ("renew", 200): "renewal", ("probe", 200): "probe"}
    n_ack = n_match = n_null = n_send = n_ans = 0
    for cid, recs in clients.items():
        own = {r["seq"]: r for r in recs}
        for r in recs:
            if r["event"] != "answer":
                continue
            n_ans += 1
            s = own.get(r["send_seq"])
            n_send += bool(s and s["event"] == "send" and s["task"] == r["task"] and s["tick"] == r["tick"])
            if r["ack_seq"] is None:
                n_null += 1
                continue
            n_ack += 1
            rec = next((x for x in recips.get(r["recipient_clock_id"], []) if x["seq"] == r["ack_seq"]), None)
            want = kind.get((r["action"], r["status"]), "reject")
            n_match += bool(rec and rec["event"] == want and rec.get("task") == r["task"])
    links["client_answer_names_recipient_record"] = dict(answers=n_ans, with_ack=n_ack, matched=n_match,
                                                         without_ack=n_null, names_own_send=n_send)
    # L4 open_confirmed <-> recipient open
    oc = [r for r in coord if r["event"] == "open_confirmed"]
    m4 = 0
    for r in oc:
        rec = [x for x in recips.get(r["recipient_clock_id"], []) if x["event"] == "open" and x["task"] == r["task"]]
        m4 += bool(rec and rec[0]["mono_ns"] == r["open_mono_ns"])
    links["open_confirmed_matches_recipient_open"] = dict(open_confirmed=len(oc), matched=m4,
                                                          note="copy of the recipient's reply; the fact is the recipient's own open record")
    # L5 coverage_confirmed <-> deadline_covered
    cc = [r for r in coord if r["event"] == "coverage_confirmed"]
    m5 = sum(bool([x for x in recips.get(r["recipient_clock_id"], []) if x["seq"] == r["covered_seq"]
                   and x["event"] == "deadline_covered" and x["task"] == r["task"]]) for r in cc)
    links["coverage_confirmed_matches_deadline_covered"] = dict(
        tasks=sum(1 for r in coord if r["event"] == "declare"), confirmed=len(cc), matched=m5,
        unconfirmed=sum(1 for r in coord if r["event"] == "coverage_unconfirmed"))
    # L6 meter_ready.ready_ns == block_open.perf_ns
    bo = {r["block"]: r for r in meter if r["event"] == "block_open"}
    mr = [r for r in coord if r["event"] == "meter_ready"]
    links["meter_ready_equals_block_open"] = dict(replies=len(mr), matched=sum(
        r["block"] in bo and bo[r["block"]]["perf_ns"] == r["ready_ns"] for r in mr))
    # L7 session_check_reply <-> meter session_check
    sc_ = {r["seq"]: r for r in meter if r["event"] == "session_check"}
    scr = [r for r in coord if r["event"] == "session_check_reply"]
    links["session_check_reply_matches_meter_record"] = dict(replies=len(scr), matched=sum(
        r["check_seq"] in sc_ and sc_[r["check_seq"]]["block"] == r["block"] for r in scr))
    # L8 alive_reply <-> alive_probe with the same probe_id
    ar = [r for r in coord if r["event"] == "alive_reply"]
    m8 = sum(bool([x for x in recips.get(r["recipient_clock_id"] or "", []) if x["event"] == "alive_probe"
                   and x["probe_id"] == r["probe_id"] and x["seq"] == r["alive_seq"]]) for r in ar)
    links["alive_reply_matches_alive_probe"] = dict(replies=len(ar), matched=m8,
                                                   without_reply=sum(r["reply_status"] != 200 for r in ar))
    # L9 cut_ack <-> node cut; L10 client_cut <-> last client record; L11 meter_session_end <-> block_close
    allrec = {recs[0]["clock_id"]: recs for recs in J.values()}
    ca = [r for r in coord if r["event"] == "cut_ack"]
    m9 = sum(bool([x for x in allrec.get(r["node_clock_id"], []) if x["seq"] == r["cut_seq"] and x["event"] == "cut"
                   and x["cut_id"] == r["cut_id"]]) for r in ca)
    links["cut_ack_matches_node_cut"] = dict(cut_sent=sum(r["event"] == "cut_sent" for r in coord), cut_ack=len(ca),
                                             matched=m9, cut_unconfirmed=sum(r["event"] == "cut_unconfirmed" for r in coord))
    cc2 = [r for r in coord if r["event"] == "client_cut"]
    links["client_cut_matches_last_client_record"] = dict(client_cut=len(cc2), matched=sum(
        r["client_clock_id"] in clients and clients[r["client_clock_id"]][-1]["seq"] == r["last_seq"] for r in cc2))
    bc = {r["seq"]: r for r in meter if r["event"] == "block_close"}
    mse = [r for r in coord if r["event"] == "meter_session_end"]
    links["meter_session_end_matches_block_close"] = dict(replies=len(mse), matched=sum(
        r["close_seq"] in bc and bc[r["close_seq"]]["block"] == r["block"] for r in mse))

    # background per block (meter's own records), missing slots counted against the declared schedule
    per_block = {}
    for b, info in blocks.items():
        o = bo.get(b)
        rr = [r for r in reqs if r["block"] == b]
        inside = [r for r in rr if r["event"] == "request"]
        tasks = o["tasks"] if o else []
        expected = len(tasks) * (o["window_slots"] if o else 0)
        per_block[info["control"]] = dict(
            faults=info["faults"], restarts_planned=info["restarts"],
            window_records=len(inside), window_slots_expected=expected, missing_in_window=expected - len(inside),
            outside_window=len(rr) - len(inside), not_ok=sum(r["status"] != "ok" for r in rr),
            exceeded=sum(r["class"] == "exceeded" for r in inside),
            planned_recorded=sum(1 for r in inside if r["planned"]),
            latency_ms_max=round(max((r["answered_perf_ns"] - r["sent_perf_ns"]) / 1e6 for r in inside), 3) if inside else None,
            send_after_slot_ms_max=round(max((r["sent_perf_ns"] - r["scheduled_perf_ns"]) / 1e6 for r in inside), 3) if inside else None)
    # regular task time on the recipient clock: open -> part completing 1, 2, 3
    task_time = {}
    for r in coord:
        if r["event"] != "declare":
            continue
        ctrl = blocks[r["block"]]["control"]
        recs = [x for c in recips.values() for x in c if x.get("task") == r["task"]]
        clocks = {x["clock_id"] for x in recs}
        op = [x for x in recs if x["event"] == "open"]
        parts = sorted({x["part"] for x in recs if x["event"] == "part"})
        if op and parts == [1, 2, 3] and len(clocks) == 1:
            last = max(x["mono_ns"] for x in recs if x["event"] == "part")
            task_time[f"{ctrl}|{r['side']}"] = dict(ms=(last - op[0]["mono_ns"]) / 1e6, clocks=len(clocks))
        else:
            task_time[f"{ctrl}|{r['side']}"] = dict(ms=None, parts=parts, clocks=len(clocks))
    ev = json.loads((a.run / "evaluation.json").read_text(encoding="utf-8"))
    prefix = {b["control"]: dict(status=b["status"], outcome=b.get("pair_outcome_prefix"),
                                 cut_round_ms=round(b["cut_round_coordinator_ns"] / 1e6, 1) if b.get("cut_round_coordinator_ns") else None,
                                 block_ms=round(b["block_duration_coordinator_ns"] / 1e6, 1) if b.get("block_duration_coordinator_ns") else None)
              for b in ev["prefix"]["blocks"]}
    pairs = {p["control"]: dict(regular=p.get("regular"), additional=p.get("additional"), pair=p.get("pair_outcome"))
             for p in ev["pairs"]}
    stored = sorted(p.name for p in a.run.iterdir())
    res = dict(evidence_kind="расчёт по старым записям; проверка программ на одном компьютере, 127.0.0.1 (не опыт)",
               inputs=dict(stand_commit=STAND_COMMIT, run_path=RUN_PATH, sha256=input_hashes(a.run)),
               run=str(a.run.name), stored_files_in_run=stored, journals=inv, blocks=per_block, links=links,
               task_time_on_recipient_clock=task_time, prefix=prefix, pairs=pairs,
               integrity_accepted=ev["integrity"]["accepted"])
    a.out.write_text(json.dumps(res, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(dict(links=links, blocks=per_block, prefix=prefix, pairs=pairs, task_time=task_time),
                     ensure_ascii=False, indent=0)[:6000])
    for n, i in inv.items():
        print(n, i["role"], i["last_event"], i["wall_minus_perf_ms_median"], i["mono_minus_perf_ms_median"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
