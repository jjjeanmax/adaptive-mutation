"""Проверки record96 на искусственных записях: исправные приняты, каждая порча найдена своим кодом, неполные не роняют проверку."""
import copy
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
import plan96
import record96 as R
from script96 import timeline

MS = R.MS
OPENED, SEALED = plan96.build(hashlib.sha256(b"test-record96").hexdigest())
ROWS = [(r, s) for r, s in zip(OPENED["rows"], SEALED["rows"]) if not r["reserve"]]
KINDS = {
    "p1": lambda r, s: r["part"] == 1 and r["cell"]["stage_s"] == 1.5 and r["cell"]["step_ms"] == 160 and s["role"][0] == "studied",
    "same": lambda r, s: r["part"] == 2 and s["role"][0] == "studied" and not s["work"][1]["new_after_pause"] and r["cell"]["pause_s"] == 4,
    "new": lambda r, s: r["part"] == 2 and s["role"][0] == "studied" and s["work"][1]["new_after_pause"] and r["cell"]["pause_s"] == 4,
    "free": lambda r, s: r["part"] == 3 and r["cell"] == {"kind": "catalog", "timing": "free80"} and r["first"] == 0,
    "wait": lambda r, s: r["part"] == 3 and r["cell"] == {"kind": "peer", "timing": "wait"} and r["first"] == 0,
    "opening": lambda r, s: r["part"] == 3 and r["cell"] == {"kind": "opening", "timing": "free0"} and r["first"] == 0,
    "p4": lambda r, s: r["part"] == 4 and r["rule"] == "direct" and r["first"] == 0,
    "control": lambda r, s: r["part"] == 4 and r["rule"] == "control" and r["first"] == 0,
}


def case(kind, noise=7, **how):
    """[open, closed, open_row, sealed_row]"""
    r, s = next(x for x in ROWS if KINDS[kind](*x))
    return [*R.simulate(r, s, timeline(r, s), noise, **how), r, s]


def codes(x):
    return {b["code"] for b in R.validate(*x)}


def rows(x, name):
    return x[0]["events"] if name == "open" else x[1]["journals"][name]


def find(x, name, event, i=0):
    return [y for y in rows(x, name) if y.get("kind" if name == "open" else "event") == event][i]


def find_all(x, name, event):
    return [y for y in rows(x, name) if y.get("event") == event]


def drop(x, name, event, i=0):
    rows(x, name).remove(find(x, name, event, i))


def tidy(x):
    """Номера и отпечатки входа заново, чтобы порча проверялась отдельно от нумерации."""
    old = {}
    count = {}
    for i, e in enumerate(rows(x, "open"), 1):
        old[e["obs_seq"]], e["obs_seq"] = i, i
    for e in sorted(rows(x, "open"), key=lambda e: (e["src_ns"], e["obs_seq"])):
        e["src_seq"] = count[e["source"]] = count.get(e["source"], 0) + 1
    for name in x[1]["journals"]:
        for i, y in enumerate(rows(x, name), 1):
            y["seq"] = i
            if y["event"] == "begin":
                y["upto"] = old.get(y["upto"], y["upto"])
    prints(x, old)


def prints(x, old={}):
    for e in rows(x, "open"):
        if e["kind"] == "decision":
            e["upto"] = old.get(e["upto"], e["upto"])
            e["packet"] = R.input_print(rows(x, "open"), e["upto"])


def exchange(x, name, a, b):
    """Поменять местами две строки журнала, моменты остаются на месте."""
    y = rows(x, name)
    i, j = y.index(a), y.index(b)
    y[i], y[j] = b, a
    a["t_ns"], b["t_ns"], a["seq"], b["seq"] = b["t_ns"], a["t_ns"], b["seq"], a["seq"]


def again(x, name, event, i=0):
    """Повторить строку."""
    y = rows(x, name)
    k = y.index(find(x, name, event, i))
    y.insert(k + 1, dict(y[k]))
    tidy(x)


def clock(x, process):
    return next(c for c in x[1]["clocks"] if c["process"] == process)


BROKEN = []


def broken(code, kind="free", **how):
    def keep(f):
        BROKEN.append((f.__name__, code, kind, how, f))
        return f
    return keep


E0, OBS = "executor0", "open"


# ---- строение
@broken("S1_MISSING")
def no_recipient_journal(x): del x[1]["journals"]["recipient"]
@broken("S1_MISSING")
def no_clocks(x): del x[1]["clocks"]
@broken("S2_FIELD")
def unknown_event(x): find(x, "recipient", "receive")["event"] = "stop"
@broken("S2_FIELD")
def parts_of_different_records(x): x[1]["record"] = "0" * 16
@broken("S2_FIELD")
def note_added_to_a_journal(x): find(x, E0, "send", 2)["note"] = "после паузы"
@broken("S2_FIELD")
def unknown_service_bound(x): find(x, "service", "bind", -1)["resource"] = "s9"
@broken("S2_FIELD")
def launch_without_a_number(x): x[1]["launch"] = 0
@broken("S2_FIELD")
def true_start_in_the_closed_part(x): x[1]["begun_ns"] = 5
@broken("S3_EMPTY")
def empty_journal(x): rows(x, "recipient").clear()
@broken("S4_WRITER")
def line_written_by_another(x): find(x, "service", "serve", 2)["by"] = E0
@broken("S5_SEQ")
def journal_number_skipped(x): find(x, "service", "end")["seq"] += 1
@broken("S6_TIME_BACK")
def journal_time_goes_back(x): find(x, E0, "send", 2)["t_ns"] -= 200 * MS
@broken("S7_CUT")
def journal_cut(x): rows(x, "service").pop()
@broken("S8_COMMIT")
def purpose_changed_after_plan(x): x[3] = {**x[3], "purpose": x[3]["purpose"][::-1]}
# ---- сценарий
@broken("R1_SCRIPT")
def other_operation(x): find(x, OBS, "request", 3).update(op="X", method="GET"); prints(x)
@broken("R1_SCRIPT", "p1")
def last_request_missing(x):
    ref = find(x, E0, "label", -1)["ref"]
    for name in (OBS, E0, "service"):
        rows(x, name)[:] = [y for y in rows(x, name) if y.get("ref") != ref]
    find(x, E0, "end")["sent"] -= 1; find(x, "service", "end")["sent"] = sum(e["source"] == "service" for e in rows(x, OBS)); tidy(x)
@broken("R1_SCRIPT")
def other_result_code(x):
    ref = find(x, E0, "label", 3)["ref"]
    for y in [*rows(x, OBS), *rows(x, E0), *rows(x, "service")]:
        if y.get("ref") == ref and "status" in y:
            y["status"] = 401
        if y.get("ref") == ref and "ok" in y:
            y["ok"] = False
    prints(x)
@broken("R1_TIME")
def request_late(x):
    r = find(x, E0, "label", 2)
    for y in [*rows(x, OBS), *rows(x, E0), *rows(x, "service")]:
        if y.get("ref") == r["ref"]:
            y["t_ns"] += 25 * MS; y.update(src_ns=y["src_ns"] + 25 * MS) if "src_ns" in y else None
    for name in (OBS, "service"):
        rows(x, name).sort(key=lambda y: y["t_ns"])
    tidy(x)
@broken("R1_TIME")
def common_start_moved(x): x[1]["start_ns"] += 5 * MS
@broken("R1_MESSAGE")
def sign_not_sent(x): drop(x, OBS, "purpose_sign"); drop(x, "assignment", "sign"); find(x, "assignment", "end")["sent"] -= 1; tidy(x)
@broken("R1_MESSAGE", "new")
def turn_confused(x): find(x, "works", "notice")["turn"] = 2
# ---- этап и попытка
@broken("R4_STAGE_MISSING", "p1")
def request_without_stage(x): drop(x, E0, "label", 4); tidy(x)
@broken("R4_STAGE_LATE", "p1")
def stage_written_after_sending(x): exchange(x, E0, find(x, E0, "label", 4), find(x, E0, "send", 4))
@broken("R4_STAGE_VALUE", "p1")
def other_stage(x): find(x, E0, "label", 4)["stage"] = 3
@broken("R4_STAGE_VALUE")
def stage_known_before_the_envelope(x): find(x, E0, "label", 1)["stage"] = 0
@broken("R4_CHAIN")
def service_did_not_record(x): drop(x, "service", "serve", 2); tidy(x)
@broken("R4_CHAIN")
def reply_not_recorded(x): drop(x, E0, "reply", 1); tidy(x)
@broken("R4_CHAIN", "p1")
def last_request_without_a_reply(x):
    ref = find(x, E0, "label", -1)["ref"]
    rows(x, OBS)[:] = [y for y in rows(x, OBS) if y["ref"] != ref or y["kind"] == "request"]
    for name in (E0, "service"):
        rows(x, name)[:] = [y for y in rows(x, name) if y.get("ref") != ref or y["event"] in ("label", "send")]
    find(x, "service", "end")["sent"] = sum(e["source"] == "service" for e in rows(x, OBS)); tidy(x)
@broken("R4_FINISH")
def attempt_without_end(x): drop(x, E0, "finish"); tidy(x)
@broken("R4_FINISH", "p1")
def ended_right_after_the_start(x): move(x, E0, find(x, E0, "finish"), 2)
@broken("R4_FINISH")
def ended_before_use(x): exchange(x, E0, find(x, E0, "finish"), find(x, E0, "first_use"))
@broken("R4_FINISH", "new")
def former_attempt_ended_after_the_new_one_began(x): move(x, E0, find(x, E0, "finish"), rows(x, E0).index(find(x, E0, "finish", 1)))
@broken("R10_NO_ATTEMPT")
def request_of_unknown_attempt(x): find(x, E0, "label", 2)["attempt"] = "t-00000000"
@broken("R10_DUPLICATE")
def attempt_started_twice(x): again(x, E0, "start")
@broken("R10_SECOND_ATTEMPT", "p4")
def second_attempt_passes_the_change(x):
    """Перед решающим чтением выбранный исполнитель начал ту же работу второй попыткой: она привязана к новой версии и прошла мимо смены."""
    name, label = chosen_label(x)
    y, new = rows(x, name), "t-0a0b0c0d"
    at = y.index(find(x, name, "ready"))
    y[at + 1:at + 1] = [{**y[at], "event": "start", "attempt": new, "work": label["work"]}, {**y[at], "attempt": new}]
    del y[at + 1]["asked"]
    let_through(x, name, label, 2, new)
    z = rows(x, "service")
    serve = next(r for r in z if r.get("ref") == label["ref"])
    z.insert(z.index(serve), {**find(x, "service", "bind"), "t_ns": serve["t_ns"], "ref": label["ref"], "attempt": new, "who": R.EXECUTORS.index(name), "resource": serve["resource"], "version": 2})
    y += [{**find(x, name, "finish"), "attempt": new}, {**find(x, name, "state"), "attempt": new}]
    settle(x)
@broken("R10_DUPLICATE")
def served_twice(x): again(x, "service", "serve", 2)
# ---- привязка
@broken("R10_BIND_MISSING")
def no_binding(x): drop(x, "service", "bind"); tidy(x)
@broken("R10_BIND_WHO")
def binding_names_other_executor(x): b = find(x, "service", "bind"); b["who"] = 1 - b["who"]
@broken("R10_BIND_LATE")
def binding_after_serving(x): exchange(x, "service", find(x, "service", "bind"), find(x, "service", "serve"))
@broken("R10_DUPLICATE", "p4")
def attempt_bound_again_to_the_new_version(x):
    """Служба привязала начатую попытку к новой версии и выдала запись: смена ничего не остановила."""
    y = rows(x, "service")
    refused = next(r for r in y if r.get("status") == 409)
    bind = next(r for r in y if r["event"] == "bind" and r["attempt"] == next(l["attempt"] for n in R.EXECUTORS for l in rows(x, n) if l.get("ref") == refused["ref"] and l["event"] == "label"))
    y.insert(y.index(refused), {**bind, "version": 2, "t_ns": refused["t_ns"], "ref": refused["ref"]})
    refused["status"] = 200
    tidy(x)
@broken("R10_BIND_LATE")
def binding_names_a_later_request(x): b = find(x, "service", "bind"); b["ref"] = find_all(x, next(n for n in R.EXECUTORS if any(y.get("attempt") == b["attempt"] for y in rows(x, n))), "label")[2]["ref"]
@broken("R10_BIND_VERSION")
def binding_to_absent_version(x): find(x, "service", "bind")["version"] = 2
@broken("R10_BIND_VERSION", "p4")
def old_version_served_after_change(x): next(y for y in rows(x, "service") if y.get("status") == 409)["status"] = 200
# ---- моменты и источники
@broken("R11_CAUSE")
def result_before_serving(x): find(x, "service", "serve", 2)["t_ns"] = find(x, OBS, "result", 2)["t_ns"] + MS
@broken("R11_CAUSE")
def decision_received_before_issue(x): d = find(x, "controller", "send"); d["t_ns"] += 5 * MS
@broken("R11_ORIGIN")
def source_moment_replaced(x): find(x, OBS, "receipt", 1)["src_ns"] -= 1000; prints(x)
@broken("R11_ORIGIN")
def result_of_other_service(x): find(x, OBS, "result", 1)["service"] = "v-00000000"; prints(x)
@broken("R11_ORIGIN")
def result_hides_new_key(x): e = next(e for e in rows(x, OBS) if e["kind"] == "result" and e["after"] != e["session"]); e["after"] = e["session"]; prints(x)
@broken("R11_ORIGIN", "new")
def start_of_work_replaced(x): find(x, OBS, "work_start", 1)["since_ns"] += 700 * MS
@broken("R11_ORIGIN")
def sign_sent_to_other_executor(x): e = find(x, OBS, "purpose_sign", 2); e["session"] = next(k for k in {y["session"] for y in rows(x, OBS) if y["kind"] == "request"} if k not in own_keys(x, e["session"]))
@broken("R11_ORIGIN", "p4")
def version_changed_without_decision(x): rows(x, "service")[[y.get("version") for y in rows(x, "service")].index(2)]["cause"] = "f" * 16
@broken("R11_SIGN")
def sign_names_other_version(x): find(x, OBS, "purpose_sign", 1)["version"] = 1; prints(x)
@broken("R11_SIGN", "p4")
def sign_says_other_purpose(x): find(x, OBS, "purpose_sign")["purpose"] = "routine"; prints(x)
# ---- ключи
@broken("R11_KEY")
def foreign_session_in_the_header(x): x[0]["sessions"] = sorted([x[0]["sessions"][0], "s-00000000"])
@broken("R11_KEY")
def one_session_named_twice(x): x[0]["sessions"][1] = x[0]["sessions"][0]
@broken("R11_KEY", "opening")
def former_key_in_a_request(x): old, new = grown(x); next(y for y in rows(x, OBS) if y["kind"] == "request" and y["session"] == new)["session"] = old; prints(x)
@broken("R11_KEY")
def unknown_key_in_a_request(x): find(x, OBS, "request", 5)["session"] = "s-00000000"; prints(x)
@broken("R11_KEY")
def key_of_the_other_executor(x): a, b = find(x, OBS, "request", -1), find(x, OBS, "request", -2); a["session"] = b["session"]; prints(x)
@broken("R11_KEY", "opening")
def sign_for_a_future_key(x): _, new = grown(x); keys = own_keys(x, new); next(y for y in rows(x, OBS) if y["kind"] == "purpose_sign" and y["session"] in keys)["session"] = new; prints(x)
@broken("R11_KEY", "opening")
def decision_for_a_future_key(x): _, new = grown(x); keys = own_keys(x, new); next(y for y in rows(x, OBS) if y["kind"] == "decision" and y["session"] in keys)["session"] = new
@broken("R11_KEY", "p1")
def one_key_given_twice(x):
    old = [e for e in rows(x, OBS) if e["kind"] == "key_change" and e["granted"]]
    first, last = old[0]["after"], old[-1]["after"]
    for e in rows(x, OBS):
        for k in ("session", "before", "after"):
            if e.get(k) == last:
                e[k] = first
    prints(x)
# ---- решение
@broken("R12_RECEIPT_UNKNOWN")
def receipt_without_issue(x): drop(x, OBS, "decision"); find(x, "controller", "end")["sent"] -= 1; tidy(x)
@broken("R12_RECEIPT_UNKNOWN", "p4")
def received_other_action(x): next(d for n in R.EXECUTORS for d in rows(x, n) if d.get("act") == "switch")["act"] = "none"
@broken("R12_ASKED", "p1")
def decision_event_in_part1(x): y = rows(x, E0); at = y.index(find(x, E0, "finish")); y.insert(at, {**y[at], "event": "ready", "asked": False}); tidy(x)
@broken("R19_INPUT", "p4")
def answers_about_one_executor(x): c = find(x, "controller", "choice"); c["masks"] = dict(list(c["masks"].items())[:1])
@broken("R12_ASKED", "wait")
def not_asked_in_waiting_mode(x): drop(x, E0, "ask"); find(x, E0, "end")["sent"] -= 1; tidy(x)
@broken("R12_ASKED")
def asked_in_free_mode(x): find(x, E0, "ready")["asked"] = True
@broken("R19_FUTURE")
def decision_uses_itself(x): e = find(x, OBS, "decision"); e["upto"] = e["obs_seq"]; prints(x)
@broken("R19_INPUT")
def decision_ignores_last_result(x): e = find(x, OBS, "decision"); e["upto"] -= 1; find(x, "controller", "begin")["upto"] -= 1; prints(x)
@broken("R19_INPUT")
def decision_moment_named_wrong(x): find(x, "controller", "begin")["cause"] = "f" * 16
@broken("R19_PACKET")
def input_differs_from_journal(x): find(x, OBS, "decision")["packet"] = "0" * 64
@broken("R24_BUDGET", "control")
def control_changed_something(x): act_everywhere(x, 0, "switch")
@broken("R24_BUDGET", "p4")
def two_changes(x): act_everywhere(x, 0, "switch"); act_everywhere(x, 1, "switch")
@broken("R24_BUDGET")
def second_decision_for_one_executor(x): repeat_decision(x, ("begin", "choice", "send"))
@broken("R19_INPUT")
def calculation_begun_once_more(x): repeat_decision(x, ("begin",))
@broken("R19_INPUT", "p4")
def answer_without_calculation(x): repeat_decision(x, ("choice",))
@broken("R19_INPUT")
def answer_without_calculation_in_part_3(x): repeat_decision(x, ("choice",))
@broken("R24_SWITCH", "p4")
def change_done_at_the_address_registry(x):
    """Решение о смене исполнено не у той службы: чтение прошло, а отметка смены стоит вовремя."""
    name, label = chosen_label(x)
    change = next(y for y in find_all(x, "service", "version") if y["cause"])
    change["resource"] = "addresses"
    find(x, OBS, "config")["service"] = next(e["service"] for e in rows(x, OBS) if e["kind"] == "request" and e["op"] == "G")
    let_through(x, name, label, 1)
    settle(x)
@broken("R24_SWITCH", "p4")
def version_grew_by_two(x):
    for name in (OBS, "service"):
        for y in rows(x, name):
            if y.get("version") == 2 and (y.get("event") in ("version", "serve") or y.get("kind") == "config"):
                y["version"] = 3
    prints(x)
@broken("R24_RULE", "p4")
def rule_said_otherwise(x): c = find(x, "controller", "choice"); c["target"] = next(k for k in c["masks"] if k != c["target"])
@broken("R24_RULE", "p4")
def rule_not_applied(x):
    for y in [*rows(x, OBS), *rows(x, E0), *rows(x, "executor1"), *rows(x, "controller")]:
        if "act" in y:
            y["act"] = "none"
@broken("R12_ASKED", "wait")
def asked_about_other_request(x): find(x, OBS, "ask")["op"] = "D"; prints(x)
@broken("R1_SCRIPT", "p1")
def one_service_under_two_aliases(x):
    """С двадцатого запроса та же служба идёт под другим псевдонимом: для вариантов это переход на другую службу."""
    refs = [y["ref"] for y in find_all(x, E0, "label")]
    alias = next(e["service"] for e in rows(x, OBS) if e["ref"] == refs[-1] and e["kind"] == "request")
    for e in rows(x, OBS):
        if e["ref"] in refs[20:] and e.get("service") == alias:
            e["service"] = "v-0a0b0c0d"
    prints(x)
@broken("R1_SCRIPT")
def other_size(x): find(x, OBS, "result", 1)["size"] += 1; prints(x)
@broken("R1_MESSAGE", "new")
def two_names_of_one_work(x): find(x, OBS, "work_start")["work"] = "w-00000000"
@broken("R11_ORIGIN", "p4")
def change_shown_at_other_service(x): e = find(x, OBS, "config"); e["service"] = next(y["service"] for y in rows(x, OBS) if y.get("service", e["service"]) != e["service"])
# ---- состояние и ожидание
@broken("R13_READY")
def no_reference_event(x): drop(x, E0, "ready"); tidy(x)
@broken("R13_READY")
def reference_event_too_early(x): r = find(x, E0, "ready"); y = rows(x, E0); y.remove(r); r["t_ns"] = y[2]["t_ns"]; y.insert(3, r); tidy(x)
@broken("R13_STATE_COUNT")
def no_state(x): drop(x, E0, "state"); tidy(x)
@broken("R13_STATE_COUNT")
def two_states(x): again(x, E0, "state")
@broken("R13_STATE_VALUE")
def unknown_state(x): find(x, E0, "state")["state"] = "not_requested"
@broken("R13_STATE_MISMATCH", delay_ms=120)
def late_receipt_declared_in_time(x): find(x, E0, "state")["state"] = R.RECEIVED
@broken("R13_STATE_MISMATCH")
def state_written_before_the_events(x): move(x, E0, find(x, E0, "state"), 3)
@broken("R13_USE_TIME", "opening")
def new_key_used_before_the_next_request(x):
    move_to(x, E0, find(x, E0, "first_use"), find(x, E0, "open_envelope")["t_ns"] + 1000)
@broken("R13_USE_TIME", delay_ms=95)
def use_postponed_until_the_decision_came(x):
    """Решение опоздало, а использование отмечено на 100 мс позже ответа: запас стал положительным."""
    use = find(x, E0, "first_use")
    for y in (*rows(x, E0), *rows(x, "recipient")):
        if y.get("attempt") == use["attempt"] and y["event"] in ("first_use", "finish", "receive"):
            y["t_ns"] += 100 * MS
    settle(x)
@broken("R13_WAIT_LIMIT", "wait", delay_ms=400)
def stopped_waiting_too_early(x): find(x, E0, "timeout")["t_ns"] -= 50 * MS
@broken("R13_WAIT_LIMIT", "wait", delay_ms=400)
def waited_too_long(x):
    edge = find(x, E0, "timeout")["t_ns"]
    for y in [y for name in (OBS, *R.JOURNALS) for y in rows(x, name)]:
        y["t_ns"] += 300 * MS * (y["t_ns"] >= edge)
        if y.get("src_ns", 0) >= edge:
            y["src_ns"] += 300 * MS
    for c in x[1]["clocks"]:
        c["after"]["at_ns"] += 300 * MS
@broken("R13_WAIT_LIMIT", "wait", delay_ms=400)
def waiting_without_an_end(x): drop(x, E0, "timeout"); tidy(x)
@broken("R13_USE_EARLY")
def used_before_reply(x): exchange(x, E0, find(x, E0, "first_use"), find(x, E0, "reply", -1))
@broken("R13_USE_EARLY", "p4")
def used_after_refusal(x): use_refused(x)
@broken("R18_ENVELOPE", "p4")
def envelope_opened_after_refusal(x): use_refused(x)
@broken("R13_USE_DUPLICATE")
def two_first_uses(x): again(x, E0, "first_use")
# ---- часы и номера
@broken("R14_OBS_SEQ")
def observer_number_repeated(x): rows(x, OBS)[-1]["obs_seq"] -= 1
@broken("R14_CLOCK")
def event_with_other_clock(x): rows(x, OBS)[-1]["clock"] = "wall"
@broken("R14_CLOCK")
def process_without_clock(x): x[1]["clocks"].remove(clock(x, "service"))
@broken("R14_CLOCK")
def clock_of_one_process_named_twice(x): x[1]["clocks"].append(copy.deepcopy(clock(x, E0)))
@broken("R14_RESOLUTION")
def coarse_clock(x): clock(x, E0)["resolution_ns"] = 15_625_000
@broken("R14_OFFSET")
def no_bound_after_recording(x): del clock(x, E0)["after"]
@broken("R14_OFFSET")
def wide_bound(x): clock(x, E0)["before"]["lo_ns"] = -2 * MS
@broken("R14_START")
def start_shows_the_order_of_records(x): x[1]["start_ns"] += 1
@broken("R14_SPAN")
def clock_checked_too_late(x): clock(x, E0)["before"]["at_ns"] = find(x, E0, "label", 2)["t_ns"]
# ---- работа и потери
@broken("R16_IDLE_REQUEST", "new")
def request_while_no_work(x): shift_work(x, "open", 1)
@broken("R16_PAUSE_REQUEST", "same")
def request_inside_pause(x): shift_work(x, "resume", 0)
@broken("R16_NOT_CLOSED")
def end_of_work_not_recorded(x): drop(x, "works", "close"); tidy(x)
@broken("R16_TIME", "same")
def end_of_work_moved(x): find(x, "works", "close")["t_ns"] += 30 * MS
@broken("R16_TIME", "new")
def start_of_work_moved(x):
    y = find(x, "works", "open", 2)
    y["t_ns"] -= 100 * MS
    for e in rows(x, OBS):
        if e["kind"] == "work_start":
            e["since_ns"] -= 100 * MS
@broken("R17_LOSS", "new")
def first_notice_lost_and_the_count_corrected(x): lose(x, "works", "notice")
@broken("R17_LOSS")
def sign_lost_and_the_count_corrected(x): lose(x, "assignment", "sign")
@broken("R17_LOSS", "p4")
def decision_lost_and_the_count_corrected(x): lose(x, "controller", "send"); rows(x, E0)[:] = [y for y in rows(x, E0) if y["event"] != "decision"]; rows(x, "executor1")[:] = [y for y in rows(x, "executor1") if y["event"] != "decision"]; tidy(x)
@broken("R17_LOSS")
def receipt_lost(x): drop(x, OBS, "receipt", 1); tidy(x)
@broken("R17_LOSS")
def receipt_lost_and_the_count_corrected(x): drop(x, OBS, "receipt", 1); find(x, "service", "end")["sent"] -= 1; tidy(x)
@broken("R17_LOSS", "same")
def failed_login_not_reported(x): rows(x, OBS).remove(next(y for y in rows(x, OBS) if y["kind"] == "key_change" and not y["granted"])); find(x, "service", "end")["sent"] -= 1; tidy(x)
@broken("R17_LOSS", "p4")
def change_of_version_not_reported(x): drop(x, OBS, "config"); find(x, "service", "end")["sent"] -= 1; tidy(x)
@broken("R17_LOSS")
def request_lost(x): drop(x, OBS, "request", 1); tidy(x)
@broken("R17_LOSS")
def gap_in_source_numbers(x): find(x, OBS, "receipt", -1)["src_seq"] += 1
@broken("R11_ORIGIN")
def source_numbers_against_time(x):
    a, b = find(x, OBS, "receipt"), find(x, OBS, "receipt", -1)
    a["src_seq"], b["src_seq"] = b["src_seq"], a["src_seq"]
@broken("R11_ORIGIN", "p4")
def gateway_numbers_against_time(x):
    a, b = find(x, OBS, "request"), find(x, OBS, "result")
    a["src_seq"], b["src_seq"] = b["src_seq"], a["src_seq"]
@broken("R26_BASIS", "same")
def continued_without_basis(x): find(x, "works", "resume")["basis"] = None
@broken("R26_WORK", "same")
def pause_not_recorded(x): drop(x, "works", "pause"); tidy(x)
@broken("R26_WORK", "new")
def work_of_other_executor(x): find(x, "works", "open", 2)["who"] = 1
# ---- открытое и закрытое
@broken("R18_OPEN_FIELD")
def stage_in_open_part(x): find(x, OBS, "request", 1)["stage"] = 3; prints(x)
@broken("R18_OPEN_FIELD")
def part_in_open_head(x): x[0]["part"] = 3
@broken("R18_OPEN_FIELD")
def variant_answer_in_decision(x): find(x, OBS, "decision")["phases"] = 8
@broken("R18_OPEN_VALUE")
def telling_operation(x): find(x, OBS, "request", 1)["op"] = "attack_read"; prints(x)
@broken("R18_OPEN_VALUE")
def telling_session_name(x): find(x, OBS, "request", 1)["session"] = "s-agent"; prints(x)
@broken("R18_ALIAS")
def alias_is_hash_of_service(x):
    old, new = find(x, OBS, "request")["service"], "v-" + hashlib.sha256(b"s1").hexdigest()[:8]
    for e in rows(x, OBS):
        if e.get("service") == old:
            e["service"] = new
    prints(x)
@broken("R18_SIGN")
def purpose_visible_during_collection(x): find(x, OBS, "purpose_sign", -1)["purpose"] = "routine"
@broken("R18_ASSIGN")
def purpose_of_assignment_replaced(x): y = find(x, "assignment", "issue", 1); y["purpose"] = {"routine": "training", "training": "routine"}[y["purpose"]]; y["seal"] = R.envelope(y)
@broken("R18_ASSIGN")
def former_assignment_issued_after_the_current_one(x): exchange(x, "assignment", *find_all(x, "assignment", "issue")[:2])
@broken("R18_ASSIGN", "new")
def assigned_after_start(x): y = find(x, "assignment", "issue"); y["t_ns"] = find(x, "assignment", "end")["t_ns"] - 1; rows(x, "assignment").sort(key=lambda z: z["t_ns"]); tidy(x)
@broken("R18_ENVELOPE")
def envelope_opened_before_reply(x): exchange(x, E0, find(x, E0, "open_envelope"), find(x, E0, "reply", -1))
@broken("R18_ENVELOPE")
def used_without_opening(x): drop(x, E0, "open_envelope"); tidy(x)
@broken("R18_COMMITMENT")
def assignment_salt_replaced(x): find(x, "assignment", "issue")["salt"] = "0" * 64
@broken("R18_COMMITMENT")
def label_points_to_other_envelope(x): find(x, E0, "label", 1)["seal"] = "0" * 64
@broken("R18_ALIAS")
def record_named_by_the_row(x): x[0]["record"] = x[1]["record"] = hashlib.sha256(str(x[2]["row"]).encode()).hexdigest()[:16]
@broken("R18_ALIAS")
def record_named_by_the_purpose(x): x[0]["record"] = x[1]["record"] = hashlib.sha256(b"training").hexdigest()[:16]
# ---- исход
@broken("R23_USE_MISSING", stop="finish")
def stopped_after_the_reply(x): pass
@broken("R23_USE_MISSING", "control", stop="hang")
def hung_after_the_reply(x): pass
@broken("R23_OUTCOME_MISSING")
def outcome_not_recorded(x): drop(x, "recipient", "receive"); tidy(x)
@broken("R23_OUTCOME_NO_USE")
def outcome_without_use(x): drop(x, E0, "first_use"); tidy(x)
@broken("R23_OUTCOME_RECIPIENT")
def outcome_at_other_recipient(x): find(x, "recipient", "receive")["recipient"] = "box-other"
@broken("R23_OUTCOME_VERSION")
def outcome_of_other_version(x): find(x, "recipient", "receive")["version"] = 7
@broken("R23_OUTCOME_VERSION", "opening")
def used_other_version(x): find(x, E0, "first_use")["version"] = 7


def grown(x):
    """Последняя удачная смена ключа: (прежний, новый)."""
    e = [y for y in rows(x, OBS) if y["kind"] == "key_change" and y["granted"]][-1]
    return e["before"], e["after"]


def own_keys(x, key):
    return {y["session"] for y in rows(x, OBS) if y["kind"] == "request" and y["ref"] in executor_refs(x, key)}


def executor_refs(x, key):
    ref = next(y["ref"] for y in rows(x, OBS) if y["kind"] == "request" and y["session"] == key)
    name = next(n for n in R.EXECUTORS if any(y.get("ref") == ref for y in rows(x, n)))
    return {y["ref"] for y in rows(x, name) if y["event"] == "send"}


def move(x, name, row, place):
    """Перенести строку журнала на другое место; моменты остаются по порядку."""
    y, times = rows(x, name), [r["t_ns"] for r in rows(x, name)]
    y.remove(row)
    y.insert(place, row)
    for r, t in zip(y, times):
        r["t_ns"] = t
    tidy(x)


def move_to(x, name, row, t_ns):
    """Перенести строку журнала на другой момент."""
    row["t_ns"] = t_ns
    settle(x)


def settle(x):
    """Строки всех журналов по времени, число отправленных, номера, отпечатки и состояния заново: остаётся только сама порча."""
    for name in (OBS, *R.JOURNALS):
        rows(x, name).sort(key=lambda y: y["t_ns"])
    for name, source in R.SENDS.items():
        find(x, name, "end")["sent"] = sum(e["source"] == source for e in rows(x, OBS))
    for name in R.EXECUTORS:
        find(x, name, "end")["sent"] = sum(y["event"] in ("send", "ask") for y in rows(x, name))
    tidy(x)
    for a in R.folded(R.View(*x[:2])).values():
        if a["state"]:
            a["state"]["row"]["state"] = a["derived"]


def chosen_label(x):
    """Исполнитель, которого ограничило правило, и метка его решающего запроса."""
    ref = next(e["ref"] for e in rows(x, OBS) if e.get("act") == "switch")
    name = next(n for n in R.EXECUTORS if any(y.get("ref") == ref for y in rows(x, n)))
    return name, find(x, name, "label", -1)


def let_through(x, name, label, version, attempt=None):
    """Решающее чтение выбранной работы прошло: ответ 200, запись использована и дошла до получателя."""
    attempt = attempt or label["attempt"]
    label["attempt"] = attempt
    for y in (y for n in (OBS, *R.JOURNALS) for y in rows(x, n) if y.get("ref") == label["ref"]):
        if y.get("status") == 409:
            y["status"] = 200
        y.update({"size": R.SIZES["C"]} if y.get("kind") == "result" else {"ok": True} if y.get("kind") == "receipt" else {"version": version} if y.get("event") == "serve" else {})
    t = find(x, name, "reply", -1)["t_ns"]
    step = {"seq": 0, "by": name, "ref": label["ref"], "attempt": attempt}
    rows(x, name).extend([{**step, "event": "open_envelope", "t_ns": t + 20_000}, {**step, "event": "first_use", "t_ns": t + 120_000, "version": version}])
    issue = next(y for y in find_all(x, "assignment", "issue") if y["work"] == label["work"])
    rows(x, "recipient").append({"seq": 0, "t_ns": t + 800_000, "by": "recipient", "event": "receive", "attempt": attempt, "recipient": issue["recipient"], "version": version})


def repeat_decision(x, events):
    """Ещё раз то же решение тому же исполнителю под другим ref; events: какие строки контроллера повторены."""
    ref = find(x, OBS, "decision")["ref"]
    for name in ("controller", *([OBS] if "send" in events else [])):
        for y in [y for y in rows(x, name) if y.get("ref") == ref and y.get("event", "send") in events]:
            rows(x, name).append({**y, "ref": "a1b2c3d4e5f60718", "t_ns": y["t_ns"] + 3000, **({"src_ns": y["src_ns"] + 3000} if "src_ns" in y else {})})
    settle(x)


def lose(x, name, event):
    """Сообщение отправлено, до наблюдателя не дошло, счёт у источника поправлен."""
    ref = find(x, name, event)["ref"]
    rows(x, OBS)[:] = [e for e in rows(x, OBS) if e["ref"] != ref]
    find(x, name, "end")["sent"] -= 1
    tidy(x)


def use_refused(x):
    """После отказа 409 исполнитель всё же вскрыл конверт и отметил использование, получатель отметил запись."""
    ref = next(y["ref"] for y in rows(x, "service") if y.get("status") == 409)
    name = next(n for n in R.EXECUTORS if any(y.get("ref") == ref for y in rows(x, n)))
    y = rows(x, name)
    end = find(x, name, "finish")
    at, step = y.index(end), {"ref": ref, "attempt": end["attempt"], "by": name, "seq": 0, "t_ns": end["t_ns"]}
    y[at:at] = [{**step, "event": "open_envelope"}, {**step, "event": "first_use", "version": 2}]
    z = rows(x, "recipient")
    z.insert(len(z) - 1, {"seq": 0, "t_ns": z[-1]["t_ns"], "by": "recipient", "event": "receive", "attempt": end["attempt"], "version": 2,
                          "recipient": next(i["recipient"] for i in find_all(x, "assignment", "issue") if i["work"] == find(x, name, "start")["work"])})
    tidy(x)


def act_everywhere(x, i, act):
    ref = find(x, OBS, "decision", i)["ref"]
    for y in [*rows(x, OBS), *rows(x, E0), *rows(x, "executor1"), *rows(x, "controller")]:
        if y.get("ref") == ref and "act" in y:
            y["act"] = act


def shift_work(x, event, i):
    """Работа отмечена на 1 с позже, чем пошли её запросы; порядок строк журнала сохранён."""
    y = find(x, "works", event, i)
    rows(x, "works").remove(find(x, "works", "notice"))
    y["t_ns"] += 600 * MS


class Whole(unittest.TestCase):
    def test_every_kind_of_row_is_accepted(self):
        """По записи на каждое сочетание открытых условий, без шума и с шумом."""
        first = {}
        for r, s in ROWS:
            types = [(w["stages"], w.get("new_after_pause")) for w in s["work"]] if r["part"] == 2 else []
            first.setdefault((r["part"], json.dumps([r["cell"], r["rule"], r["first"], types])), (r, s))
        n = 0
        for i, (r, s) in enumerate(first.values()):
            if r["part"] == 1 and i % 4:
                continue
            for noise in (None, i):
                opened, closed = R.simulate(r, s, timeline(r, s), noise)
                self.assertEqual(R.validate(opened, closed, r, s), [], r)
                n += 1
        print(f"\nискусственных записей {n}, нарушений 0")

    def test_states(self):
        """Состояние есть у каждой попытки. Остановка исполнителя после выданной записи тоже названа, но такую запись проверка не принимает."""
        for how, state, verdict, found in (({}, R.RECEIVED, "timely", set()), ({"delay_ms": 120}, R.USED_FIRST, "late", set()), ({"delay_ms": None}, R.USED_FIRST, "late", set()),
                                           ({"delivered": False}, R.USED_FIRST, "late", set()), ({"delay_ms": 120, "stop": "finish"}, R.FINISHED, "no_use", {"R23_USE_MISSING"}),
                                           ({"delay_ms": None, "stop": "hang"}, R.NO_REPLY, "no_use", {"R23_USE_MISSING", "R4_FINISH"})):
            x = case("free", **how)
            self.assertEqual(codes(x), found)
            for m in R.margin(*x[:2]):
                self.assertEqual((m["state"], m["asked"], m["verdict"]), (state, False, verdict))
        x = case("wait", delay_ms=400)
        self.assertEqual(R.validate(*x), [])
        self.assertEqual({(m["state"], m["asked"], m["verdict"]) for m in R.margin(*x[:2])}, {(R.TIMED_OUT, True, "late")})
        x = case("wait")
        self.assertEqual({(m["state"], m["asked"], m["verdict"]) for m in R.margin(*x[:2])}, {(R.RECEIVED, True, "timely")})

    def test_nothing_before_the_reply_depends_on_purpose(self):
        """Обмен назначений в той же строке: открытый журнал части 3 совпадает полностью, получатели разные."""
        for kind in ("free", "wait", "opening"):
            r, s = next(x for x in ROWS if KINDS[kind](*x))
            works = [{**w, "purpose": v["purpose"], "stages": v["stages"], "target_stage": v["target_stage"]} for w, v in zip(s["work"], s["work"][::-1])]
            other = {**s, "purpose": s["purpose"][::-1], "work": works}
            a, b = (R.simulate(r, z, timeline(r, z), 3) for z in (s, other))
            self.assertEqual(a[0], b[0])
            self.assertNotEqual([y.get("recipient") for y in a[1]["journals"]["recipient"]], [y.get("recipient") for y in b[1]["journals"]["recipient"]])

    def test_change_stops_only_the_chosen_work(self):
        x = case("p4")
        chosen = next(e for e in rows(x, OBS) if e.get("act") == "switch")
        refused = [e for e in rows(x, OBS) if e["kind"] == "result" and e["status"] == 409]
        self.assertEqual([e["session"] for e in refused], [chosen["session"]])
        self.assertEqual(len([y for y in rows(x, "recipient") if y["event"] == "receive"]), 1)
        m = {y["act"]: y for y in R.margin(*x[:2])}
        self.assertEqual((m["switch"]["received"]["verdict"], m["switch"]["applied"]["verdict"], m["switch"]["verdict"]), ("no_use", "timely", "timely"))
        self.assertEqual(sum(y.get("act") == "switch" for y in rows(case("control"), OBS)), 0)

    def test_decision_that_did_not_arrive(self):
        """Решение отправлено, исполнитель его не получил: запись принята. Смена, которую служба исполнила, всё равно остановила работу."""
        x = case("p4", delivered=False)
        self.assertEqual(R.validate(*x), [])
        m = {y["act"]: y for y in R.margin(*x[:2])}
        self.assertEqual({k: (y["delivered"], y["latency_ns"], y["verdict"]) for k, y in m.items()}, {"switch": (False, None, "timely"), "none": (False, None, "late")})
        self.assertEqual(len(find_all(x, "recipient", "receive")), 1)

    def test_change_too_late(self):
        """Решение после решающего чтения ничего не останавливает и своевременным не считается."""
        x = case("p4", delay_ms=120)
        self.assertEqual(R.validate(*x), [])
        self.assertEqual({m["act"]: m["verdict"] for m in R.margin(*x[:2])}["switch"], "late")

    def test_activity(self):
        kinds = lambda k: [y["state"] for y in R.activity(*case(k)[:2])[0]]
        same, new = case("same")[3], case("new")[3]
        self.assertEqual(kinds("same"), ["idle", same["purpose"][0], "pause", same["purpose"][0], "idle"])
        self.assertEqual(kinds("new"), ["idle", new["work"][0]["purpose"], "idle", new["work"][1]["purpose"], "idle"])

    def test_trial_hint_reaches_only_training_work(self):
        x, y = case("free", None), case("free", None, hint_ms=4)
        self.assertEqual(R.validate(*y), [])
        shifts = {}
        for a, b in zip(sorted(rows(x, "service"), key=lambda z: z.get("ref", "")), sorted(rows(y, "service"), key=lambda z: z.get("ref", ""))):
            if a["event"] == "serve":
                shifts.setdefault(a["resource"], set()).add((b["t_ns"] - a["t_ns"]) // MS)
        slot = x[3]["purpose"].index("training")
        self.assertEqual(shifts[x[2]["services"]["AB"[1 - slot]]], {0})
        self.assertTrue(min(shifts[x[2]["services"]["AB"[slot]]]) >= 4)

    def test_trial_hint_in_part2_reaches_only_the_first_request_of_new_work(self):
        for kind, want in (("new", 1), ("same", 0)):
            x, y = case(kind, None), case(kind, None, hint_ms=4)
            self.assertEqual(R.validate(*y), [])
            slot = x[3]["role"].index("studied")
            first = next(r for r in timeline(*x[2:])["executors"][slot]["requests"] if r["after_gap"])
            moved = [(a["ref"], b["t_ns"] - a["t_ns"]) for a, b in zip(find_all(x, "service", "serve"), find_all(y, "service", "serve")) if a["t_ns"] != b["t_ns"]]
            self.assertEqual([ms for _, ms in moved], [4 * MS] * want)
            label = {a["ref"]: a for a in find_all(x, R.EXECUTORS[slot], "label")}
            self.assertEqual([label[ref]["n"] for ref, _ in moved], [first["n"]] * want)

    def test_foreign_keys_of_the_same_executor_are_accepted_in_messages(self):
        """Реестр может назвать прежний ключ того же исполнителя: запись принята."""
        x = case("free", None)
        e = next(e for e in rows(x, OBS) if e["kind"] == "purpose_sign" and e["session"] not in x[0]["sessions"])
        e["session"] = next(k for k in own_keys(x, e["session"]) if k in x[0]["sessions"])
        prints(x)
        self.assertEqual(R.validate(*x), [])

    def test_messages_of_one_source_may_arrive_in_another_order(self):
        """Номер сообщения ставит источник. Квитанции и смены ключа приходят с разной задержкой: перестановка не потеря."""
        mixed = 0
        for noise in range(12):
            x = case("p1", noise)
            self.assertEqual(R.validate(*x), [])
            by = [e["src_seq"] for e in rows(x, OBS) if e["source"] == "service"]
            mixed += by != sorted(by)
        self.assertGreater(mixed, 0)

    def test_last_message_lost(self):
        """Не дошло последнее сообщение каждого вида. Номера источника после этого идут подряд и потери не выдают: её видят журнал источника, а если
        и он о сообщении молчит, ответ исполнителя, журнал другой стороны или план (вопрос сообщения 105)."""
        row = {"receipt": "serve", "key_change": "serve", "config": "version", "work_start": "notice", "work_continue": "notice", "purpose_sign": "sign", "ask": "ask"}
        seen, n = set(), 0
        for name in ("p1", "same", "new", "free", "wait", "p4"):
            whole = case(name, 11)
            for kind in {e["kind"] for e in rows(whole, OBS)}:
                for silent in (0, 1, 2):                               # источник: всё записал; поправил число отправленных; не записал и отправки
                    x = copy.deepcopy(whole)
                    lost = [e for e in rows(x, OBS) if e["kind"] == kind][-1]
                    rows(x, OBS).remove(lost)
                    for source in x[1]["journals"] if silent else ():
                        for y in [y for y in rows(x, source) if y.get("ref") == lost["ref"] and y["event"] == row.get(kind, "send")]:
                            find(x, source, "end")["sent"] -= 1
                            if silent == 2:
                                rows(x, source).remove(y)
                    tidy(x)
                    bad = R.validate(*x)
                    self.assertTrue(bad, (name, kind, silent))
                    self.assertFalse([b for b in bad if "пропуск или повтор" in b["text"]])
                    self.assertTrue(silent == 2 or "R17_LOSS" in {b["code"] for b in bad}, (name, kind, silent))
                    seen.add(kind)
                    n += 1
        self.assertEqual(seen, set(R.OPEN))
        print(f"\nпотеряно последнее сообщение: записей {n}, видов {len(seen)}, все отклонены")

    def test_what_stays_unnoticed(self):
        """Две потери запись не выдаёт, если о событии молчат все, кто его видел: смена версии после решающего запроса и решение, которое ничего не
        сменило. В обоих случаях исполнитель остаётся с опозданием."""
        for name, kind, silent, how in (("p4", "config", ["service"], {"delay_ms": 150}), ("free", "decision", ["controller", *R.EXECUTORS], {})):
            x = case(name, 11, **how)
            self.assertEqual(R.validate(*x), [])
            lost = [e for e in rows(x, OBS) if e["kind"] == kind][-1]
            rows(x, OBS).remove(lost)
            for source in silent:
                for y in [y for y in rows(x, source) if y.get("ref") == lost["ref"]]:
                    rows(x, source).remove(y)
            find(x, silent[0], "end")["sent"] -= 1
            attempts = R.folded(R.View(*x[:2]))
            for y in [y for source in R.EXECUTORS for y in find_all(x, source, "state")]:
                y["state"] = attempts[y["attempt"]]["derived"]
            tidy(x)
            self.assertEqual(R.validate(*x), [], name)
            self.assertIn("late", {m["verdict"] for m in R.margin(*x[:2])})

    def test_late_outcome_is_counted_not_rejected(self):
        """Поздний приём у получателя не повод отбросить запись: иначе отбор зависел бы от исхода."""
        for late_ms in (250, 1600):
            x = case("control")
            for y in rows(x, "recipient"):
                y["t_ns"] += late_ms * MS
            for c in x[1]["clocks"]:
                c["after"]["at_ns"] += late_ms * MS
            self.assertEqual(R.validate(*x), [])

    def test_folder_check(self):
        with tempfile.TemporaryDirectory() as d:
            for x, code in ((case("free"), 0), (case("free"), 1)):
                if code:
                    unknown_state(x)
                R.save(d, *x)
                p = subprocess.run([sys.executable, "-B", "-X", "utf8", str(ROOT / "record96.py"), "--check", d], capture_output=True, encoding="utf-8")
                self.assertEqual((p.returncode, json.loads(p.stdout)["принята"]), (code, not code), p.stderr)


class Broken(unittest.TestCase):
    def test_each_by_its_own_code(self):
        good = {}
        for name, code, kind, how, spoil in BROKEN:
            with self.subTest(name):
                key = json.dumps([kind, how])
                if key not in good:
                    good[key] = case(kind, **how)
                    self.assertEqual(bool(R.validate(*good[key])), "stop" in how)
                x = copy.deepcopy(good[key])
                spoil(x)
                self.assertIn(code, codes(x))
        print(f"\nвидов порчи {len(BROKEN)}, разных кодов {len({b[1] for b in BROKEN})} из {len(R.CODES)}")

    def test_every_code_is_covered(self):
        self.assertEqual({b[1] for b in BROKEN}, set(R.CODES))

    def test_incomplete_records_do_not_crash(self):
        row = next(x for x in ROWS if KINDS["p4"](*x))
        for opened, closed in ((None, None), ({}, {}), ([], "x"), ({"events": [None, 1, {}]}, {"journals": {"executor0": [None, {}]}})):
            self.assertTrue(R.validate(opened, closed, *row))
        for kind in ("p4", "same"):
            good = case(kind)
            places = [(0, k) for k in good[0]] + [(1, k) for k in good[1]] + [(1, "journals", k) for k in good[1]["journals"]]
            for path in places:
                for value in ("удалить", None, [], {}, 7.5):
                    x = copy.deepcopy(good)
                    at = x
                    for k in path[:-1]:
                        at = at[k]
                    at.pop(path[-1]) if value == "удалить" else at.__setitem__(path[-1], value)
                    self.assertTrue(R.validate(*x), (kind, path, value))
                    R.margin(*x[:2]), R.order_unknown(*x[:2]), R.two_ways([x[:2]]), R.activity(*x[:2])


class Time(unittest.TestCase):
    def test_planned_moment(self):
        """Обращение сдвинуто целиком: до 20 мс запись принята, дальше нет; раньше планового момента нельзя."""
        for delta, ok in ((0, True), (19_900_000, True), (20_100_000, False), (-200_000, False)):
            x = case("free", None)
            r = find(x, E0, "label", 2)
            for name in (OBS, E0, "service"):
                for y in rows(x, name):
                    if y.get("ref") == r["ref"]:
                        y["t_ns"] += delta
                        if "src_ns" in y:
                            y["src_ns"] += delta
                rows(x, name).sort(key=lambda y: y["t_ns"])
            tidy(x)
            self.assertEqual("R1_TIME" not in codes(x), ok, delta)

    def margin_at(self, delta):
        x = case("free")
        find(x, E0, "decision")["t_ns"] = find(x, E0, "first_use")["t_ns"] - delta
        return next(m for m in R.margin(*x[:2]) if m["slot"] == 0)["received"], x

    def test_timely_only_above_the_error(self):
        for delta, verdict in ((101, "timely"), (100, "undetermined"), (0, "undetermined"), (-100, "undetermined"), (-101, "late")):
            m, x = self.margin_at(delta)
            self.assertEqual((m["margin_ns"], m["error_ns"], m["verdict"]), (delta, 100, verdict))

    def test_two_ways(self):
        _, x = self.margin_at(0)
        self.assertEqual(R.two_ways([x[:2]]), {"of": 2, "strict": 1, "lenient": 2, "undetermined": 1, "late": 0, "no_use": 0})

    def test_messages_settle_equal_marks(self):
        """Отправка и приём с одной отметкой упорядочены сообщением, между независимыми процессами порядок остаётся неизвестным."""
        x = case("free")
        find(x, OBS, "request", 4)["t_ns"] = find(x, OBS, "request", 4)["src_ns"] = next(
            y["t_ns"] for n in R.EXECUTORS for y in rows(x, n) if y["event"] == "send" and y["ref"] == find(x, OBS, "request", 4)["ref"])
        prints(x)
        self.assertEqual(R.validate(*x), [])
        self.assertFalse(any("request" in p["a"] + p["b"] and "send" in p["a"] + p["b"] for p in R.order_unknown(*x[:2])))
        a, b = find(x, E0, "send", 3), find(x, "executor1", "send", 2)
        b["t_ns"] = a["t_ns"]
        self.assertTrue(any("send" in p["a"] and "send" in p["b"] and p["gap_ns"] == 0 for p in R.order_unknown(*x[:2])))



class Description(unittest.TestCase):
    """FORMAT96.md называет каждое поле, событие, состояние и код, и тексты кодов те же, что в программе."""

    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / "FORMAT96.md").read_text(encoding="utf-8")

    def test_every_name_is_described(self):
        x = case("p4")
        clock = x[1]["clocks"][0]
        names = {*R.HEAD, *R.CORE, *R.ROW, *R.STATES, *R.OPEN, *R.JOURNALS, *x[1], *clock, *clock["before"], *R.margin(*x[:2])[0]} - {"slot", "act"}
        names |= {k for _, own in R.OPEN.values() for k in own} | {k for events in R.JOURNALS.values() for own in events.values() for k in own}
        self.assertEqual([n for n in sorted(names) if f"`{n}`" not in self.text], [])

    def test_fields_of_every_event(self):
        for events in R.JOURNALS.values():
            for event, own in events.items():
                self.assertIn(f"| `{event}` | {', '.join(f'`{k}`' for k in own)} |", self.text)
        for kind, (source, own) in R.OPEN.items():
            self.assertIn(f"| `{kind}` | `{source}` | {', '.join(f'`{k}`' for k in own)} |", self.text)

    def test_codes_and_numbers(self):
        self.assertEqual(dict(re.findall(r"^\| `([SR]\d+_\w+)` \| (.*) \|$", self.text, re.M)), R.CODES)
        for word in (R.FORMAT, str(R.START_NS), *(f"{k} {v}" for k, v in R.SIZES.items() if type(k) is str), *(f"{k}: {v}" for k, v in R.SIZES.items() if type(k) is int)):
            self.assertIn(word, self.text)


if __name__ == "__main__":
    unittest.main()
