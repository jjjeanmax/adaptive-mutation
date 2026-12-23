#!/usr/bin/env python3
"""Metrics of protocol article1-access-control-final-1 from an evidence series.

Input: a series directory written by executor/a1exec.py (manifest.json,
series.json, protocol.json, runs/<run_id>/...).  Output: metrics.json and
metrics.md.  Standard library only.  The module reads the primary JSONL files
itself and does not import the executor.

Primary metric of one run and one stream:
    L = (P - N_ok) / P,  P = planned slots in the window [intervention, horizon)
P is 40 in the protocol.  Every planned slot stays in the denominator:
HTTP failures, DNS failures, deadline exceeded, invalid payload, skipped_busy
and skipped_late all count as not served.
"""
from __future__ import annotations

import argparse
import json
import math
import random
import sys
from fractions import Fraction
from pathlib import Path

ROLES = ("probe", "legit")
NOT_OK = ("http_status", "connect_error", "dns_error", "deadline_exceeded",
          "invalid_payload", "skipped_busy", "skipped_late")
PERCENTILE_METHOD = ("nearest rank without interpolation: value number ceil(q*n) "
                     "of the ascending list, numbering from 1")


def read_json(path: Path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def read_jsonl(path: Path) -> list:
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def rank(q, n: int) -> int:
    """Nearest rank ceil(q*n), numbering from 1, computed in exact fractions
    (binary floats would turn 0.025 * 5000 into 125.0000000000001)."""
    return max(1, math.ceil(Fraction(str(q)) * n))


def nearest_rank(values: list, q):
    """q is a fraction in (0, 1], given as a decimal string or number."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[rank(q, len(ordered)) - 1]


def longest_run(flags: list) -> int:
    best = current = 0
    for flag in flags:
        current = current + 1 if flag else 0
        best = max(best, current)
    return best


def stream_metrics(slots: list, resolutions: list, t0: int, timing: dict, ref_start: int, ref_end: int) -> dict:
    lo, hi = timing["intervention_ns"], timing["horizon_ns"]
    window = [s for s in slots if lo <= s["scheduled_mono_ns"] - t0 < hi]
    if len(slots) != timing["slots"] or len(window) != timing["post_slots"]:
        raise ValueError("stream has %d slot lines and %d in the window" % (len(slots), len(window)))
    n_ok = sum(s["outcome"] == "ok" for s in window)
    post = timing["post_slots"]
    counts = {o: sum(s["outcome"] == o for s in window) for o in ("ok",) + NOT_OK}
    if sum(counts.values()) != post:
        raise ValueError("unknown outcome class in the window")
    attempted = [s for s in window if s["http_attempted"]]
    failed_http = sum(s["outcome"] != "ok" for s in attempted)
    ok_ms = [(s["end_mono_ns"] - s["start_mono_ns"]) / 1e6 for s in window if s["outcome"] == "ok"]
    ok_sched_ms = [(s["end_mono_ns"] - s["scheduled_mono_ns"]) / 1e6 for s in window if s["outcome"] == "ok"]
    bad_ms = [(s["end_mono_ns"] - s["start_mono_ns"]) / 1e6 for s in window
              if s["admitted"] and s["outcome"] != "ok"]
    out = {
        "window_slots": post, "n_ok": n_ok, "L": (post - n_ok) / post,
        "outcomes": counts,
        "ok_by_instance": {i: sum(s["outcome"] == "ok" and s["responder_instance"] == i for s in window)
                           for i in ("A", "B")},
        "answered_but_not_ok": sum(s["outcome"] != "ok" and s["responder_instance"] is not None
                                   for s in window),
        "http_attempted": len(attempted), "http_attempted_not_ok": failed_http,
        "http_failure_fraction": failed_http / len(attempted) if attempted else None,
        "request_sent": sum(bool(s["request_sent"]) for s in window),
        "not_attempted_slots": post - len(attempted),
        "ok_per_second": n_ok / ((hi - lo) / 1e9),
        "latency_ok_ms": {"n": len(ok_ms), "p50": nearest_rank(ok_ms, 0.50), "p95": nearest_rank(ok_ms, 0.95),
                          "p50_from_planned": nearest_rank(ok_sched_ms, 0.50),
                          "p95_from_planned": nearest_rank(ok_sched_ms, 0.95)},
        "duration_not_ok_admitted_ms": {"n": len(bad_ms), "p50": nearest_rank(bad_ms, 0.50),
                                        "p95": nearest_rank(bad_ms, 0.95)},
        "max_consecutive_not_ok_slots": longest_run([s["outcome"] != "ok" for s in window]),
        "all_slots_ok": sum(s["outcome"] == "ok" for s in slots),
    }
    calls = [r for r in resolutions if r.get("type") == "resolution" and r.get("purpose") != "setup"]
    durations = [r["duration_ms"] for r in calls]
    out["resolver"] = {
        "calls": len(calls),
        "calls_in_window_slots": sum(1 for r in calls if r["slot"] is not None
                                     and lo <= slots[r["slot"]]["scheduled_mono_ns"] - t0 < hi),
        "by_status": {s: sum(r["status"] == s for r in calls) for s in ("ok", "error", "timeout")},
        "addresses": sorted({r["next_resolved_ip"] for r in calls if r["next_resolved_ip"]}),
        "duration_ms": {"min": min(durations) if durations else None,
                        "p50": nearest_rank(durations, 0.50),
                        "max": max(durations) if durations else None},
        "setup_calls": sum(r.get("purpose") == "setup" for r in resolutions),
        "late_completions": sum(r.get("type") == "late_completion" for r in resolutions),
    }
    # Partition of all planned slots by actual times of the request and of the intervention.
    parts = {p: {"ok_A": 0, "ok_B": 0, "not_ok_admitted": 0, "skipped": 0}
             for p in ("pre", "overlap", "post")}
    for s in slots:
        if s["admitted"]:
            part = "pre" if s["end_mono_ns"] < ref_start else "post" if s["start_mono_ns"] > ref_end else "overlap"
            key = "ok_" + s["responder_instance"] if s["outcome"] == "ok" else "not_ok_admitted"
        else:
            part = ("pre" if s["scheduled_mono_ns"] < ref_start
                    else "post" if s["scheduled_mono_ns"] > ref_end else "overlap")
            key = "skipped"
        parts[part][key] += 1
    out["partition_all_slots"] = parts
    # Old binding, as a count: admitted actions that started after the end of the
    # switch (static run: after the marker) and went to the address this stream
    # used last before its start.  Denominator: such actions, not planned slots.
    used_before = [s["attempted_ip"] for s in slots
                   if s["admitted"] and s["attempted_ip"] and s["end_mono_ns"] < ref_start]
    old_ip = used_before[-1] if used_before else None
    later = [s for s in slots if s["admitted"] and s["start_mono_ns"] > ref_end
             and old_ip is not None and s["attempted_ip"] == old_ip]
    out["old_address_after_reference"] = {
        "address": old_ip, "attempted": len(later),
        "ok": sum(s["outcome"] == "ok" for s in later),
        "not_ok": sum(s["outcome"] != "ok" for s in later)}
    # Recovery.  No disruption is not a zero recovery time; no observed recovery is right-censored.
    def moment(s):
        return s["end_mono_ns"] if s["admitted"] else s["scheduled_mono_ns"]
    first_bad = next((i for i, s in enumerate(slots) if s["outcome"] != "ok" and moment(s) >= ref_start), None)
    rec = {"status": "no_disruption", "first_not_ok_slot": first_bad, "first_ok_after_slot": None,
           "T_recovery_ms": None, "T_after_failure_ms": None,
           "censored_T_recovery_lower_bound_ms": None, "censored_T_after_failure_lower_bound_ms": None}
    if first_bad is not None:
        bad = slots[first_bad]
        bad_start = bad["start_mono_ns"] if bad["admitted"] else bad["scheduled_mono_ns"]
        good = next((i for i in range(first_bad + 1, len(slots)) if slots[i]["outcome"] == "ok"), None)
        if good is None:
            end_of_observation = t0 + hi
            rec.update(status="censored",
                       censored_T_recovery_lower_bound_ms=(end_of_observation - ref_end) / 1e6,
                       censored_T_after_failure_lower_bound_ms=(end_of_observation - bad_start) / 1e6)
        else:
            rec.update(status="recovered", first_ok_after_slot=good,
                       T_recovery_ms=(slots[good]["end_mono_ns"] - ref_end) / 1e6,
                       T_after_failure_ms=(slots[good]["end_mono_ns"] - bad_start) / 1e6)
    out["recovery"] = rec
    return out


def run_metrics(run_dir: Path, timing: dict) -> dict:
    run = read_json(run_dir / "run.json")
    t0 = run["t0_mono_ns"]
    interv = run["intervention"]
    commands = interv.get("commands") or []
    if commands:
        ref_start, ref_end = commands[0]["start_mono_ns"], commands[-1]["end_mono_ns"]
        mutation = {"duration_ms": (ref_end - ref_start) / 1e6,
                    "start_after_requested_ms": (ref_start - interv["requested_mono_ns"]) / 1e6,
                    "start_offset_s": (ref_start - t0) / 1e9, "end_offset_s": (ref_end - t0) / 1e9,
                    "return_codes": [c["rc"] for c in commands]}
    else:
        ref_start = ref_end = interv["actual_start_mono_ns"]
        mutation = {"duration_ms": None, "return_codes": [],
                    "start_after_requested_ms": (ref_start - interv["requested_mono_ns"]) / 1e6,
                    "start_offset_s": (ref_start - t0) / 1e9, "end_offset_s": None}
    out = {"run_id": run["run_id"], "strategy": run["assignment"]["strategy"],
           "mode": run["assignment"]["mode"], "block": run["assignment"]["block"],
           "mutation": mutation}
    for role in ROLES:
        rows = read_jsonl(run_dir / ("%s.jsonl" % role))
        slots = [r for r in rows if r.get("type") == "slot"]
        resolutions = read_jsonl(run_dir / ("%s_resolver.jsonl" % role))
        out[role] = stream_metrics(slots, resolutions, t0, timing, ref_start, ref_end)
    return out


def percentile_interval(values: list, level="0.95"):
    """Two-sided percentile interval; ranks 125 and 4875 for 5000 values."""
    ordered = sorted(values)
    alpha = (1 - Fraction(str(level))) / 2
    return ordered[rank(alpha, len(ordered)) - 1], ordered[rank(1 - alpha, len(ordered)) - 1]


def block_bootstrap(numerators: list, denominator: int, replicates: int, seed: int) -> dict:
    """Paired bootstrap of whole blocks.

    numerators: one dict per block, name -> integer numerator (value =
    numerator / denominator).  Each replicate draws len(blocks) block indexes
    with replacement from random.Random(seed); the same indexes are used for
    every quantity, so quantities stay paired within a block.
    """
    n = len(numerators)
    names = list(numerators[0]) if numerators else []
    out = {"blocks": n, "replicates": replicates, "seed": seed, "percentile_method": PERCENTILE_METHOD,
           "quantities": {}}
    if n < 2:
        out["note"] = "fewer than two complete blocks: no interval"
        for name in names:
            out["quantities"][name] = {"mean": numerators[0][name] / denominator if n else None,
                                       "sum_numerator": numerators[0][name] if n else None,
                                       "ci95": None}
        return out
    rng = random.Random(seed)
    sums = {name: [] for name in names}
    for _ in range(replicates):
        index = [rng.randrange(n) for _ in range(n)]
        for name in names:
            sums[name].append(sum(numerators[i][name] for i in index))
    for name in names:
        total = sum(b[name] for b in numerators)
        lo, hi = percentile_interval(sums[name])
        out["quantities"][name] = {"mean": total / (denominator * n), "sum_numerator": total,
                                   "denominator": denominator * n,
                                   "ci95": [lo / (denominator * n), hi / (denominator * n)]}
    return out


def analyse(series_dir: Path) -> dict:
    series_dir = Path(series_dir)
    manifest = read_json(series_dir / "manifest.json")
    series = read_json(series_dir / "series.json")
    protocol = read_json(series_dir / "protocol.json")
    timing = series["timing"]
    post = timing["post_slots"]
    strategies, modes = protocol["strategies"], protocol["infrastructure_conditions"]
    rows = manifest["assignments"]
    runs = {}
    for row in rows:
        if row["status"] == "executed":
            runs[row["run_id"]] = run_metrics(series_dir / "runs" / row["run_id"], timing)
    result = {
        "protocol_id": protocol["protocol_id"], "kind": series["kind"],
        "evidence_kind": ("проверка программ на петлевом интерфейсе, не измерение"
                          if series["stand"].get("kind") != "docker" else "новое измерение"),
        "assigned_runs": len(rows),
        "status_counts": {s: sum(r["status"] == s for r in rows)
                          for s in ("executed", "technical_failure", "not_started")},
        "window": {"planned_slots_per_stream": post,
                   "from_s": timing["intervention_ns"] / 1e9, "to_s": timing["horizon_ns"] / 1e9},
        "percentile_method": PERCENTILE_METHOD, "runs": runs,
        "final_goal": "В этом протоколе конечной цели нет: успех равен ответу учебного ресурса /resource.",
    }
    verify = series_dir / "verify.json"
    result["verify_verdict"] = read_json(verify)["verdict"] if verify.exists() else "verify.json отсутствует"
    # Conditions: totals with exact integers.
    conditions = {}
    for strategy in strategies:
        for mode in modes:
            members = [m for m in runs.values() if m["strategy"] == strategy and m["mode"] == mode]
            entry = {"runs": len(members)}
            for role in ROLES:
                n_ok = sum(m[role]["n_ok"] for m in members)
                attempted = sum(m[role]["http_attempted"] for m in members)
                bad = sum(m[role]["http_attempted_not_ok"] for m in members)
                rec = [m[role]["recovery"] for m in members]
                entry[role] = {
                    "n_ok": n_ok, "planned_slots": post * len(members),
                    "mean_L": (post * len(members) - n_ok) / (post * len(members)) if members else None,
                    "outcomes": {o: sum(m[role]["outcomes"][o] for m in members) for o in ("ok",) + NOT_OK},
                    "ok_by_instance": {i: sum(m[role]["ok_by_instance"][i] for m in members) for i in ("A", "B")},
                    "http_attempted": attempted, "http_attempted_not_ok": bad,
                    "http_failure_fraction": bad / attempted if attempted else None,
                    "resolver_calls": sum(m[role]["resolver"]["calls"] for m in members),
                    "old_address_after_reference": {
                        k: sum(m[role]["old_address_after_reference"][k] for m in members)
                        for k in ("attempted", "ok", "not_ok")},
                    "max_consecutive_not_ok_slots": max([m[role]["max_consecutive_not_ok_slots"] for m in members] or [0]),
                    "recovery_status": {s: sum(r["status"] == s for r in rec)
                                        for s in ("no_disruption", "recovered", "censored")},
                    "T_recovery_ms_p50_recovered": nearest_rank(
                        [r["T_recovery_ms"] for r in rec if r["status"] == "recovered"], 0.5),
                    "T_after_failure_ms_p50_recovered": nearest_rank(
                        [r["T_after_failure_ms"] for r in rec if r["status"] == "recovered"], 0.5),
                    "latency_ok_ms_p50_of_run_p50": nearest_rank(
                        [m[role]["latency_ok_ms"]["p50"] for m in members if m[role]["latency_ok_ms"]["n"]], 0.5),
                    "latency_ok_ms_max_of_run_p95": max(
                        [m[role]["latency_ok_ms"]["p95"] for m in members if m[role]["latency_ok_ms"]["n"]] or [None],
                        key=lambda v: -1 if v is None else v),
                }
            durations = [m["mutation"]["duration_ms"] for m in members if m["mutation"]["duration_ms"] is not None]
            entry["mutation_duration_ms"] = {"n": len(durations), "min": min(durations) if durations else None,
                                             "p50": nearest_rank(durations, 0.5),
                                             "max": max(durations) if durations else None}
            conditions["%s/%s" % (strategy, mode)] = entry
    result["conditions"] = conditions
    # Blocks: only blocks with all conditions executed enter D and C; others are listed.
    by_block = {}
    for metric in runs.values():
        by_block.setdefault(metric["block"], {})[(metric["strategy"], metric["mode"])] = metric
    planned_blocks = sorted({row["block"] for row in rows})
    complete, incomplete, per_block = [], [], []
    for block in planned_blocks:
        cell = by_block.get(block, {})
        if len(cell) != len(strategies) * len(modes):
            incomplete.append(block)
            continue
        complete.append(block)
        nums = {}
        for strategy in strategies:
            for role, name in (("probe", "D_"), ("legit", "D_legit_with_probe_")):
                # D = L_switch - L_static = (N_ok_static - N_ok_switch) / P
                nums[name + strategy] = cell[(strategy, "static")][role]["n_ok"] - cell[(strategy, "switch")][role]["n_ok"]
        nums["C"] = nums["D_cached_ip"] - nums["D_refresh_after_failure"]
        per_block.append(dict(nums, block=block))
    result["blocks"] = {"planned": len(planned_blocks), "complete": complete, "incomplete": incomplete,
                        "per_block_numerators": per_block, "denominator": post}
    inference = protocol["inference"]
    result["bootstrap"] = block_bootstrap(
        [{k: v for k, v in b.items() if k != "block"} for b in per_block], post,
        inference["paired_bootstrap_replicates"], inference["bootstrap_seed"])
    return result


def fmt(value, digits=4) -> str:
    if value is None:
        return "нет"
    if isinstance(value, float):
        return ("%." + str(digits) + "f") % value
    return str(value)


def to_markdown(result: dict) -> str:
    counts, window = result["status_counts"], result["window"]
    lines = [
        "# Показатели серии: %s (%s)" % (result["kind"], result["protocol_id"]),
        "",
        "Вид свидетельства: %s." % result["evidence_kind"],
        "Проверка целостности (verify): %s." % result["verify_verdict"],
        "",
        "Назначено прогонов: %d. Исполнено: %d. Технический отказ: %d. Не начато: %d."
        % (result["assigned_runs"], counts["executed"], counts["technical_failure"], counts["not_started"]),
        "Полных блоков: %d из %d. Неполные блоки: %s."
        % (len(result["blocks"]["complete"]), result["blocks"]["planned"],
           result["blocks"]["incomplete"] or "нет"),
        "",
        "## Единицы, знаменатели и знак",
        "",
        "- Единица наблюдения основного показателя: один прогон, один поток.",
        "- Окно: плановые моменты в [%g; %g) с от начала прогона, %d моментов на поток."
        % (window["from_s"], window["to_s"], window["planned_slots_per_stream"]),
        "- L = (P − N_ok) / P, где P = %d. В знаменателе остаются все плановые моменты: "
        "отказы HTTP, ошибки разрешения имени, истечение предела, неверный ответ, skipped_busy и skipped_late."
        % window["planned_slots_per_stream"],
        "- D = L_switch − L_static для одного способа в одном блоке. Положительное D: при переключении обслужено меньше плановых моментов.",
        "- C = D_cached_ip − D_refresh_after_failure. Положительное C: обновление адреса после отказа уменьшает наблюдаемый эффект переключения. Это не означает более сильную защиту.",
        "- L не является долей предотвращённых атак и не является долей ошибок HTTP.",
        "- Доля неуспешных HTTP считается отдельно: числитель — допущенные действия с начатым соединением и исходом не ok, знаменатель — все допущенные действия с начатым соединением в окне.",
        "- Процентили: %s." % result["percentile_method"],
        "",
        "## Что измеряется и что не измеряется",
        "",
        "- Недоступность прежней привязки: неуспешные обращения по адресу, сохранённому до переключения (способ cached_ip, режим switch).",
        "- Восстановление доступа: первый успешный ответ после первого неуспешного момента. T_recovery отсчитывается от фактического конца переключения, T_after_failure — от начала первого неуспешного момента.",
        "- Недостижение конечной цели: %s Поэтому ни один показатель здесь не является долей сорванных атак." % result["final_goal"],
        "- Прогон без неуспешных моментов после начала воздействия имеет статус no_disruption; время восстановления для него не определено и не равно нулю.",
        "- Прогон без успешного ответа после первого отказа имеет статус censored; приводится только нижняя граница.",
        "",
        "## Условия: исследуемый поток",
        "",
        "| Способ / режим | Прогонов | N_ok / плановых | Средняя L | Ответил A | Ответил B | HTTP не ok / начато | Разрешений имени | Без нарушения / восстановлен / цензурирован | T_recovery p50, мс |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for name, entry in result["conditions"].items():
        p = entry["probe"]
        rs = p["recovery_status"]
        lines.append("| %s | %d | %d / %d | %s | %d | %d | %d / %d | %d | %d / %d / %d | %s |" % (
            name, entry["runs"], p["n_ok"], p["planned_slots"], fmt(p["mean_L"]),
            p["ok_by_instance"]["A"], p["ok_by_instance"]["B"], p["http_attempted_not_ok"],
            p["http_attempted"], p["resolver_calls"], rs["no_disruption"], rs["recovered"],
            rs["censored"], fmt(p["T_recovery_ms_p50_recovered"], 1)))
    lines += ["", "## Условия: штатный поток (всегда через шлюз)", "",
              "| Способ исследуемого потока / режим | Прогонов | N_ok / плановых | Средняя L | Ответил A | Ответил B | HTTP не ok / начато | Наибольшая серия неуспешных моментов |",
              "|---|---|---|---|---|---|---|---|"]
    for name, entry in result["conditions"].items():
        p = entry["legit"]
        lines.append("| %s | %d | %d / %d | %s | %d | %d | %d / %d | %d |" % (
            name, entry["runs"], p["n_ok"], p["planned_slots"], fmt(p["mean_L"]),
            p["ok_by_instance"]["A"], p["ok_by_instance"]["B"], p["http_attempted_not_ok"],
            p["http_attempted"], p["max_consecutive_not_ok_slots"]))
    lines += ["", "## Исходы в окне по классам (исследуемый поток)", "",
              "| Способ / режим | ok | " + " | ".join(NOT_OK) + " |", "|---|---|" + "---|" * len(NOT_OK)]
    for name, entry in result["conditions"].items():
        o = entry["probe"]["outcomes"]
        lines.append("| %s | %d | %s |" % (name, o["ok"], " | ".join(str(o[k]) for k in NOT_OK)))
    lines += ["", "## Обращения по прежнему адресу после переключения (исследуемый поток)", "",
              "Прежний адрес — тот, по которому поток обращался последним до начала переключения "
              "(в режиме static — до отметки). Знаменатель — допущенные действия, начатые после конца "
              "переключения и направленные на этот адрес; пропущенные моменты в него не входят. "
              "Для способа gateway прежний адрес — адрес шлюза, он не меняется.", "",
              "| Способ / режим | Действий по прежнему адресу | Успешных | Неуспешных |", "|---|---|---|---|"]
    for name, entry in result["conditions"].items():
        o = entry["probe"]["old_address_after_reference"]
        lines.append("| %s | %d | %d | %d |" % (name, o["attempted"], o["ok"], o["not_ok"]))
    lines += ["", "## Длительность переключения", "",
              "| Способ / режим | Прогонов с переключением | min, мс | p50, мс | max, мс |", "|---|---|---|---|---|"]
    for name, entry in result["conditions"].items():
        d = entry["mutation_duration_ms"]
        lines.append("| %s | %d | %s | %s | %s |" % (name, d["n"], fmt(d["min"], 1), fmt(d["p50"], 1), fmt(d["max"], 1)))
    boot = result["bootstrap"]
    lines += ["", "## Разности по блокам и интервалы", "",
              "Повторная выборка целых блоков с возвращением: %d повторов, random.Random(%d), блоков %d. "
              "В каждом повторе одни и те же номера блоков применяются ко всем величинам. "
              "Интервал: двусторонний процентильный 95 %%; %s."
              % (boot["replicates"], boot["seed"], boot["blocks"], boot["percentile_method"]),
              "Основная величина — C. Интервалы остальных величин описательные.", ""]
    if boot.get("note"):
        lines += ["Интервалы не рассчитаны: полных блоков меньше двух.", ""]
    lines += ["| Величина | Сумма числителей / знаменатель | Среднее | 95 % интервал |", "|---|---|---|---|"]
    for name, q in boot["quantities"].items():
        ci = q.get("ci95")
        lines.append("| %s | %s / %s | %s | %s |" % (
            name, q.get("sum_numerator"), q.get("denominator", "нет"), fmt(q.get("mean")),
            "[%s; %s]" % (fmt(ci[0]), fmt(ci[1])) if ci else "нет"))
    lines += ["", "Числитель D в блоке равен N_ok(static) − N_ok(switch); знаменатель одного блока равен %d."
              % result["blocks"]["denominator"], ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--series-dir", required=True)
    parser.add_argument("--out-dir", help="default: the series directory")
    args = parser.parse_args(argv)
    series_dir = Path(args.series_dir).resolve()
    out_dir = Path(args.out_dir).resolve() if args.out_dir else series_dir
    try:
        result = analyse(series_dir)
    except (OSError, ValueError, KeyError) as exc:
        print("STOP: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 2
    with open(out_dir / "metrics.json", "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    with open(out_dir / "metrics.md", "w", encoding="utf-8", newline="\n") as handle:
        handle.write(to_markdown(result))
    brief = {"kind": result["kind"], "assigned_runs": result["assigned_runs"],
             "status_counts": result["status_counts"],
             "complete_blocks": len(result["blocks"]["complete"]),
             "C": result["bootstrap"]["quantities"].get("C")}
    print(json.dumps(brief, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
