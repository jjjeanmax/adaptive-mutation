"""Сводные таблицы основной серии статьи 1 по архиву журналов (прогон GitHub Actions 51331828409).

    python -B analysis/tables.py --series-dir <архив>/main --out-dir ПАПКА

Пишет в ПАПКУ три файла: pairs.csv (120 строк, строка на пару испытаний), tables.json (все числа)
и TABLES.md (те же числа для чтения). Существующие файлы не заменяет.

Программа написана 1 января 2027 года, после сбора серии. Величины L, D, C, их интервалы, доля
неудач среди начатых попыток и время восстановления берутся из программ, которые объявлены раньше:
metrics.py (заморожена до сбора), transitions.py и pairs120.py (написаны после сбора). Остальное
здесь описательное и на L, D, C не влияет. Порог 1 с для долгих обращений шлюза выбран после
просмотра архива.

Обозначения: а — начало первой команды переключения, б — конец третьей (run.json); окно — плановые
моменты от 10 до 30 с, 40 на клиента в испытании; потеря — плановый момент окна без своевременного
ответа, в том числе пропуск запуска. Только стандартная библиотека.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import metrics  # noqa: E402
import pairs120  # noqa: E402
import transitions  # noqa: E402
from metrics import ROLES, nearest_rank, read_json, read_jsonl  # noqa: E402

NS = 1_000_000_000
LONG_MS = 1000.0
STRATEGIES = ("cached_ip", "refresh_after_failure", "resolve_each_request", "gateway")
NAMES = {"cached_ip": "прежний адрес", "refresh_after_failure": "обновление после неудачи",
         "resolve_each_request": "обновление перед каждым обращением", "gateway": "через шлюз"}
CLIENTS = {"probe": "исследуемый", "legit": "штатный"}
CSV_FIELDS = ["block", "strategy", "switch_ms"] + [
    "%s_%s" % (role, field) for role in ROLES
    for field in ("served_static", "served_switch", "no_answer", "skipped", "status",
                  "T_b_ms", "T_f_ms", "T_e_ms", "not_before_ms")]


def ms(ns):
    return None if ns is None else round(ns / 1e6, 6)


def median_mid(values: list) -> float:
    ordered = sorted(values)
    half = len(ordered) // 2
    return ordered[half] if len(ordered) % 2 else (ordered[half - 1] + ordered[half]) / 2


def spread(values: list):
    values = [v for v in values if v is not None]
    if not values:
        return {"n": 0}
    return {"n": len(values), "min": min(values), "median": nearest_rank(values, "0.5"), "max": max(values)}


def offset_ns(run: dict) -> float:
    """Настенное минус монотонное время узла: среднее по парам показаний в начале и в конце испытания."""
    pairs = (run["clock_pair_start"], run["clock_pair_end"])
    return sum(p[1] - (p[0] + p[2]) / 2 for p in pairs) / len(pairs)


def load_run(series_dir: Path, run_id: str) -> dict:
    folder = series_dir / "runs" / run_id
    run = read_json(folder / "run.json")
    out = {"run": run, "t0": run["t0_mono_ns"]}
    out["a"], out["b"] = pairs120.interval(run)
    shift = offset_ns(run)
    for role in ROLES:
        out[role] = [x for x in read_jsonl(folder / (role + ".jsonl")) if x.get("type") == "slot"]
        out[role + "_names"] = read_jsonl(folder / (role + "_resolver.jsonl"))
    calls = []
    for g in read_jsonl(folder / "gateway.slice.jsonl"):
        end = g["ts"] * 1e9 - shift
        calls.append({"ms": g["latency_ms"], "status": g["status"], "backend": g.get("backend"),
                      "start": end - g["latency_ms"] * 1e6, "end": end})
    out["calls"] = calls
    return out


def in_window(data: dict, role: str) -> list:
    lo, hi = data["run"]["timing"]["intervention_ns"], data["run"]["timing"]["horizon_ns"]
    return [s for s in data[role] if lo <= s["scheduled_mono_ns"] - data["t0"] < hi]


def crosses(slot: dict, a: int, b: int) -> bool:
    return bool(slot["admitted"]) and slot["start_mono_ns"] <= b and slot["end_mono_ns"] >= a


def requester(data: dict, call: dict, roles: tuple):
    """Чей запрос вызвал обращение шлюза: допущенное действие с наибольшим началом не позже начала обращения.

    Шлюз однопоточный, поэтому долгое обращение вызвал тот, кто начал последним перед ним и ещё ждал ответа.
    """
    slack = 2e6  # записи шлюза и клиента сведены к одним часам с точностью до долей миллисекунды
    found = [(s["start_mono_ns"], role, s["slot"]) for role in roles for s in data[role]
             if s["admitted"] and s["start_mono_ns"] <= call["start"] + slack and s["end_mono_ns"] >= call["start"]]
    return max(found)[1:] if found else None


def describe(series_dir: Path, rows: list, per_stream: dict) -> dict:
    """Один проход по журналам 240 испытаний: всё, чего нет в прежних программах."""
    out_all = Counter()
    ok_path = Counter()
    before = {}
    delay_command, delay_wake, lengths = [], [], []
    calls = {"n": 0, "below_50ms": 0, "from_50ms_to_1s": 0, "at_least_1s": 0, "code_200": 0, "code_503": 0}
    long_calls, in_switch, loss_by_code = [], Counter(), {"200": [0, 0], "503": [0, 0]}
    top_clean, top_static = [], []
    own_way = {"runs_with_loss": 0, "started_by_investigated": 0, "regular_losses_there": 0, "regular_losses_all": 0}
    each = {"runs_without_loss": 0, "runs_with_loss": 0, "losses_per_such_run": [], "no_action_during_switch": 0,
            "failed": [], "late_names": [], "name_call_in_switch": [0, 0], "no_name_call_in_switch": [0, 0]}
    refresh_pattern = Counter()
    single, old, latest = [], {}, {"direct": [], "gateway": []}
    probe_gateway = {"runs_without_loss": 0, "losses_per_run": [], "runs_with_long_call": 0}
    stages = {}
    shortest = None
    for row in rows:
        data = load_run(series_dir, row["run_id"])
        strategy, mode, a, b = row["strategy"], row["mode"], data["a"], data["b"]
        mark = data["t0"] + data["run"]["timing"]["intervention_ns"]
        delay_wake.append(data["run"]["intervention"]["actual_start_mono_ns"] - mark)
        lost = {}
        for role in ROLES:
            for s in data[role]:
                out_all[s["outcome"]] += 1
                if s["outcome"] == "ok":
                    ok_path["direct" if role == "probe" and strategy != "gateway" else "gateway"] += 1
                if s["scheduled_mono_ns"] < mark:
                    cell = before.setdefault("%s/%s/%s" % (strategy, mode, role), [0, 0])
                    cell[0] += s["outcome"] == "ok"
                    cell[1] += 1
            window = in_window(data, role)
            bad = [s for s in window if s["outcome"] != "ok"]
            lost[role] = len(bad)
            if mode == "switch":
                count = stages.setdefault("%s/%s" % (strategy, role), Counter())
                for s in bad:
                    count["skipped" if not s["admitted"] else "%s:%s" % (s["outcome"], s["deadline_stage"])] += 1
                group = ("gateway" if role == "legit" or strategy == "gateway"
                         else "direct" if strategy != "cached_ip" else None)
                if group:
                    begins = [s["start_mono_ns"] if s["admitted"] else s["scheduled_mono_ns"] for s in bad]
                    latest[group] += [(x - b) / 1e9 for x in begins if x > b]
        for c in data["calls"]:
            calls["n"] += 1
            calls["code_%d" % c["status"]] += 1
            calls["below_50ms" if c["ms"] < 50 else "from_50ms_to_1s" if c["ms"] < LONG_MS else "at_least_1s"] += 1
        longs = [c for c in data["calls"] if c["ms"] >= LONG_MS]
        top = max((c["ms"] for c in data["calls"]), default=0.0)
        if mode == "static":
            top_static.append(top)
            if longs:
                raise ValueError("%s: долгое обращение шлюза без переключения" % row["run_id"])
            continue
        lengths.append(b - a)
        delay_command.append(a - mark)
        roles = ROLES if strategy == "gateway" else ("legit",)
        for c in longs:
            who = requester(data, c, roles)
            first = None if who is None else min(s["slot"] for s in in_window(data, who[0]))
            long_calls.append({"block": row["block"], "strategy": strategy, "ms": c["ms"], "status": c["status"],
                               "backend": c["backend"], "inside": a < c["start"] < b,
                               "to_edge_ms": min(c["start"] - a, b - c["start"]) / 1e6,
                               "client": who and who[0], "first_moment": who is not None and who[1] == first})
            loss_by_code[str(c["status"])][0] += 1
            loss_by_code[str(c["status"])][1] += lost["legit"]
        if len(longs) > 1:
            raise ValueError("%s: два долгих обращения шлюза" % row["run_id"])
        started = any(a <= c["start"] <= b for c in data["calls"])
        in_switch["runs_with_call_started_in_switch" if started else "runs_without_such_call"] += 1
        in_switch["%s_long_and_loss" % ("with" if started else "without")] += bool(longs) and lost["legit"] > 0
        in_switch["%s_no_loss" % ("with" if started else "without")] += lost["legit"] == 0
        if not lost["legit"]:
            top_clean.append(top)
        if strategy == "gateway":
            probe_gateway["runs_without_loss"] += lost["probe"] == 0
            if lost["probe"]:
                probe_gateway["losses_per_run"].append(lost["probe"])
                probe_gateway["runs_with_long_call"] += bool(longs)
            own_way["regular_losses_all"] += lost["legit"]
            if lost["legit"]:
                own_way["runs_with_loss"] += 1
                if long_calls and longs and long_calls[-1]["client"] == "probe":
                    own_way["started_by_investigated"] += 1
                    own_way["regular_losses_there"] += lost["legit"]
            stream = per_stream[(row["block"], strategy, "switch", "probe")]
            if stream["status"] == "recovered" and (shortest is None or stream["T_f_ns"] < shortest[0]):
                k = stream["first_fail_slot"]
                prev = data["probe"][k - 1]
                shortest = (stream["T_f_ns"], data["probe"][k]["outcome"], prev["end_mono_ns"] - prev["start_mono_ns"],
                            prev["outcome"])
        window = in_window(data, "probe")
        if strategy in ("cached_ip", "refresh_after_failure"):
            # прежний адрес: тот, по которому клиент обращался последним до начала переключения
            address = [s["attempted_ip"] for s in data["probe"]
                       if s["admitted"] and s["attempted_ip"] and s["end_mono_ns"] < a][-1]
            later = [s for s in data["probe"] if s["admitted"] and s["start_mono_ns"] > b and s["attempted_ip"] == address]
            cell = old.setdefault(strategy, [0, 0])
            cell[0] += len(later)
            cell[1] += sum(s["outcome"] == "ok" for s in later)
        if strategy == "cached_ip":
            end_first = data["run"]["intervention"]["commands"][0]["end_mono_ns"]
            for s in window:
                if s["outcome"] == "ok":
                    single.append({"block": row["block"], "responder": s["responder_instance"],
                                   "after_first_command_start_ms": ms(s["start_mono_ns"] - a),
                                   "duration_ms": ms(s["end_mono_ns"] - s["start_mono_ns"]),
                                   "before_first_command_end_ms": ms(end_first - s["end_mono_ns"])})
        if strategy == "refresh_after_failure":
            count = Counter(s["outcome"] for s in window)
            names = sum(s["resolved_this_action"] for s in window)
            refresh_pattern["no_answer=%d skipped=%d names=%d" % (count["deadline_exceeded"], count["skipped_busy"], names)] += 1
        if strategy == "resolve_each_request":
            touched = any(crosses(s, a, b) for s in data["probe"])
            if lost["probe"]:
                each["runs_with_loss"] += 1
                each["losses_per_such_run"].append(lost["probe"])
            else:
                each["runs_without_loss"] += 1
                each["no_action_during_switch"] += not touched
            first = min(s["slot"] for s in window)
            for s in window:
                if s["admitted"] and s["outcome"] != "ok":
                    each["failed"].append({"first_moment": s["slot"] == first, "stage": s["deadline_stage"],
                                           "address": s["resolved_ip"]})
            each["late_names"] += [(r["duration_ms"], r["next_resolved_ip"]) for r in data["probe_names"]
                                   if r.get("type") == "late_completion"]
            begun = any(r.get("type") == "resolution" and r.get("purpose") != "setup" and a <= r["start_mono_ns"] <= b
                        for r in data["probe_names"])
            cell = each["name_call_in_switch" if begun else "no_name_call_in_switch"]
            cell[0] += 1
            cell[1] += lost["probe"] > 0
    groups = {code: [c for c in long_calls if c["status"] == code] for code in (200, 503)}
    near_1s = [c["ms"] for c in groups[503] if c["ms"] < 2000]
    addresses = Counter({"172.28.100.11": "A", "172.28.100.12": "B"}.get(f["address"], "нет") for f in each["failed"])
    late = [d for d, _ in each["late_names"]]
    return {
        "all_moments": {"planned": sum(out_all.values()), "outcomes": dict(sorted(out_all.items())),
                        "ok_direct": ok_path["direct"], "ok_gateway": ok_path["gateway"]},
        "before_10s": {k: before[k] for k in sorted(before)},
        "switch": {"runs": len(lengths), "min_ms": ms(min(lengths)), "median_nearest_rank_ms": ms(nearest_rank(lengths, "0.5")),
                   "median_half_sum_ms": ms(median_mid(lengths)), "max_ms": ms(max(lengths)),
                   "over_200_ms": sum(x > 200_000_000 for x in lengths),
                   "wake_after_mark_max_ms": ms(max(delay_wake)), "first_command_after_mark_max_ms": ms(max(delay_command))},
        "old_address_after_switch": {k: {"started": v[0], "ok": v[1]} for k, v in sorted(old.items())},
        "cached_ip_successes_in_window": single,
        "loss_stages": {k: dict(sorted(v.items())) for k, v in sorted(stages.items())},
        "refresh_runs": dict(refresh_pattern),
        "each_runs": {"without_loss": each["runs_without_loss"], "with_loss": each["runs_with_loss"],
                      "losses_per_run_with_loss": sorted(set(each["losses_per_such_run"])),
                      "without_loss_and_no_action_during_switch": each["no_action_during_switch"],
                      "failed_actions": len(each["failed"]), "failed_on_first_moment": sum(f["first_moment"] for f in each["failed"]),
                      "address_received_before_deadline": dict(sorted(addresses.items())),
                      "late_names": {"n": len(late), "min_ms": round(min(late), 3), "max_ms": round(max(late), 3),
                                     "addresses": sorted({ip for _, ip in each["late_names"]})},
                      "name_call_started_in_switch": {"runs": each["name_call_in_switch"][0], "with_loss": each["name_call_in_switch"][1]},
                      "no_name_call_in_switch": {"runs": each["no_name_call_in_switch"][0], "with_loss": each["no_name_call_in_switch"][1]}},
        "gateway_way_runs": dict(probe_gateway, losses_per_run=sorted(probe_gateway["losses_per_run"]),
                                 shortest_T_f={"ms": ms(shortest[0]), "first_loss": shortest[1],
                                               "previous_action_ms": ms(shortest[2]), "previous_outcome": shortest[3]}),
        "gateway_calls": dict(
            calls, long_by_code={"200": spread([c["ms"] for c in groups[200]]), "503": spread([c["ms"] for c in groups[503]])},
            long_200_backends=sorted({c["backend"] for c in groups[200]}),
            long_503_near_1s=spread(near_1s), long_503_others=sorted(c["ms"] for c in groups[503] if c["ms"] >= 2000),
            long_started_inside_switch=sum(c["inside"] for c in long_calls),
            long_nearest_to_switch_edge_ms=round(min(c["to_edge_ms"] for c in long_calls), 3),
            long_from_first_moment=sum(c["first_moment"] for c in long_calls),
            long_by_client=dict(sorted(Counter(c["client"] for c in long_calls).items())),
            max_ms_switch_runs_without_regular_loss=max(top_clean), max_ms_static_runs=max(top_static)),
        "regular_client": {"losses_in_runs_with_long_200": {"runs": loss_by_code["200"][0], "lost": loss_by_code["200"][1]},
                           "losses_in_runs_with_long_503": {"runs": loss_by_code["503"][0], "lost": loss_by_code["503"][1]},
                           "gateway_way": own_way, "gateway_call_during_switch": dict(sorted(in_switch.items()))},
        "latest_loss_after_switch_s": {"refresh_and_each": round(max(latest["direct"]), 6),
                                       "gateway_flows": round(max(latest["gateway"]), 6)},
    }


def clocks(series_dir: Path):
    """Неопределённость согласования часов узла и клиентов перед серией, мкс (лежит рядом с main/)."""
    path = series_dir.parent / "preflight.json"
    if not path.is_file():
        return None
    checks = read_json(path)["checks"]
    return {role: checks["clock_" + role]["result"]["uncertainty_ns"] / 1000 for role in ROLES}


def analyse(series_dir: Path) -> tuple:
    series_dir = Path(series_dir)
    base = metrics.analyse(series_dir)
    pairs = pairs120.analyse(series_dir)
    around = transitions.analyse(series_dir)
    per_stream = {(r["block"], r["strategy"], r["mode"], r["client"]): r for r in pairs["rows"]}
    rows = read_json(series_dir / "manifest.json")["assignments"]
    extra = describe(series_dir, rows, per_stream)
    runs = base["runs"]
    table, legit_runs = {}, {}
    for st in STRATEGIES:
        boot = base["bootstrap"]["quantities"]["D_" + st]
        static, switch = base["conditions"][st + "/static"], base["conditions"][st + "/switch"]
        members = [m for m in runs.values() if m["strategy"] == st and m["mode"] == "switch"]
        cell = {"served_static": static["probe"]["n_ok"], "served_switch": switch["probe"]["n_ok"],
                "of": switch["probe"]["planned_slots"], "D_numerator": boot["sum_numerator"], "D": boot["mean"],
                "D_interval": boot["ci95"]}
        for role in ROLES:
            around_cell = around["conditions"]["%s/switch/%s" % (st, role)]
            rec = pairs["groups"]["%s/switch/%s" % (st, role)]
            cell[role] = {
                "lost": around_cell["window_not_ok"], "no_answer": around_cell["window_not_ok_by_kind"]["not_served_in_time"],
                "skipped": around_cell["window_not_ok_by_kind"]["skipped"],
                "errors": around_cell["window_not_ok_by_kind"]["error_of_started_action"],
                "runs_with_loss": around_cell["runs_with_not_ok"],
                "longest_row": switch[role]["max_consecutive_not_ok_slots"],
                "attempts": switch[role]["http_attempted"], "failed_attempts": switch[role]["http_attempted_not_ok"],
                "name_calls": switch[role]["resolver_calls"],
                "name_calls_in_window": sum(m[role]["resolver"]["calls_in_window_slots"] for m in members),
                "latency_median_ms": switch[role]["latency_ok_ms_p50_of_run_p50"],
                "runs_with_success": sum(m[role]["n_ok"] > 0 for m in members),
                "status": rec["status"], "first_loss_skipped": rec["first_fail_kind"]["skipped_busy"] + rec["first_fail_kind"]["skipped_late"],
                "T_b_ms": rec["T_b"], "T_f_ms": rec["T_f"], "T_e_ms": rec["T_e"], "not_before_ms": rec["censored_lower_b"]}
        table[st] = cell
    boot = base["bootstrap"]["quantities"]["C"]
    c_blocks = pairs["C_by_block_of_40"]
    legit_static = sum(base["conditions"][st + "/static"]["legit"]["n_ok"] for st in STRATEGIES)
    legit_lost = {k: sum(table[st]["legit"][k] for st in STRATEGIES) for k in ("lost", "no_answer", "skipped", "errors", "runs_with_loss")}
    result = {
        "series": "51331828409", "protocol_id": base["protocol_id"],
        "evidence_kind": "пересчёт журналов серии; описательные строки написаны после сбора и L, D, C не меняют",
        "runs": dict(base["status_counts"], assigned=base["assigned_runs"], blocks_complete=len(base["blocks"]["complete"]),
                     blocks_planned=base["blocks"]["planned"], pairs=pairs["pairs_count"], verify=base["verify_verdict"],
                     files_with_checksum=len(read_json(series_dir / "SHA256SUMS.json"))),
        "clock_uncertainty_us": clocks(series_dir),
        "bootstrap": {"replicates": base["bootstrap"]["replicates"], "seed": base["bootstrap"]["seed"],
                      "ranks": [metrics.rank("0.025", base["bootstrap"]["replicates"]), metrics.rank("0.975", base["bootstrap"]["replicates"])]},
        "ways": table,
        "C": {"numerator": boot["sum_numerator"], "of": boot["denominator"], "C": boot["mean"], "interval": boot["ci95"],
              "by_block_of_40": c_blocks, "blocks_by_value": dict(sorted(Counter(str(c) for c in c_blocks).items())),
              "blocks_below_38": [i + 1 for i, c in enumerate(c_blocks) if c < 38]},
        "regular_total": dict(legit_lost, served_static=legit_static, served_switch=4 * table["cached_ip"]["of"] - legit_lost["lost"],
                              of=4 * table["cached_ip"]["of"],
                              share=legit_lost["lost"] / (4 * table["cached_ip"]["of"]), runs=120,
                              runs_without_loss=120 - legit_lost["runs_with_loss"]),
        "losses_around_switch": {
            key: {"during": c["window_not_ok_overlap"], "within_1s": c["window_not_ok_start_within_1s_after_end"],
                  "later": c["window_not_ok_later"], "before": c["window_not_ok_pre"]}
            for key, c in sorted(around["conditions"].items()) if "/switch/" in key},
        "rule_checks": pairs["rule_checks"],
    }
    result.update(extra)
    result["gateway_calls"]["code_200_above_client_successes"] = extra["gateway_calls"]["code_200"] - extra["all_moments"]["ok_gateway"]
    first = list(extra["before_10s"].values())
    result["before_10s_summary"] = {"streams": len(first), "planned_each": min(v[1] for v in first), "ok_each_min": min(v[0] for v in first)}
    lines = []
    length = {(r["block"], r["strategy"]): runs[r["run_id"]]["mutation"]["duration_ms"] for r in rows if r["mode"] == "switch"}
    kinds = {}
    for row in rows:
        if row["mode"] == "switch":
            for role in ROLES:
                o = runs[row["run_id"]][role]["outcomes"]
                kinds[(row["block"], row["strategy"], role)] = (o["deadline_exceeded"], o["skipped_busy"] + o["skipped_late"])
    for block in base["blocks"]["complete"]:
        for st in STRATEGIES:
            line = {"block": block, "strategy": st, "switch_ms": "%.6f" % length[(block, st)]}
            for role in ROLES:
                s0, s1 = per_stream[(block, st, "static", role)], per_stream[(block, st, "switch", role)]
                line.update({role + "_served_static": s0["served"], role + "_served_switch": s1["served"],
                             role + "_no_answer": kinds[(block, st, role)][0], role + "_skipped": kinds[(block, st, role)][1],
                             role + "_status": s1["status"]})
                for name, key in (("T_b_ms", "T_b_ns"), ("T_f_ms", "T_f_ns"), ("T_e_ms", "T_e_ns"), ("not_before_ms", "lower_b_ns")):
                    line["%s_%s" % (role, name)] = "" if s1[key] is None else "%.6f" % (s1[key] / 1e6)
            lines.append(line)
    return result, lines


def csv_text(lines: list) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(lines)
    return buffer.getvalue()


def num(value, digits=None) -> str:
    """Число по-русски: запятая, пробел между разрядами у пяти цифр и больше."""
    if value is None:
        return "нет"
    text = str(value) if digits is None else "%.*f" % (digits, value)
    whole, _, rest = text.partition(".")
    if len(whole.lstrip("-")) > 4:
        whole = "{:,}".format(int(whole)).replace(",", "\u00a0")
    return whole + ("," + rest if rest else "")


def times(cell: dict, digits=1) -> str:
    if not cell["n"]:
        return "нет"
    return "%d: %s / %s / %s" % (cell["n"], num(cell["min_ms"], digits), num(cell["median_ms"], digits), num(cell["max_ms"], digits))


def course(key: str) -> str:
    """«no_answer=1 skipped=1 names=1» словами."""
    words = {"no_answer": "без ответа", "skipped": "пропуск запуска", "names": "разрешение имени"}
    return ", ".join("%s %s" % (words[name], value) for name, value in (part.split("=") for part in key.split()))


def to_markdown(t: dict) -> str:
    out = ["# Таблицы основной серии статьи 1", "",
           "Файл порождён программой `main_series/analysis/tables.py` по архиву прогона %s. Руками его не правят." % t["series"],
           "Числа описывают учебный стенд. Ни одно из них не является долей предотвращённых атак.", "",
           "Слова. Испытание: работа обоих клиентов в течение 30 с. Плановый момент: время, в которое клиент по расписанию",
           "должен обратиться к службе. Окно: 40 моментов от 10 до 30 с. Потеря: момент окна без ответа в срок. Пропуск",
           "запуска: потеря, при которой клиент ещё ждал прошлого ответа и новое обращение не начал. Действие: начатое",
           "обращение вместе с разрешением имени. Неудача соединения: соединение начато, но верного ответа в срок нет; если к",
           "сроку не получен даже адрес, соединение не начато и сюда не входит. Переключение: время от начала первой до конца",
           "третьей команды смены.", "",
           "## Исследуемый клиент: сколько моментов обслужено", "",
           "| Способ | Без смены | Со сменой | Потери | D | Интервал 95 % |", "|---|---:|---:|---:|---:|---|"]
    for st in STRATEGIES:
        c = t["ways"][st]
        same = c["D_interval"][0] == c["D_interval"][1]
        out.append("| %s (`%s`) | %s из %s | %s из %s | %s | %s | %s |" % (
            NAMES[st], st, num(c["served_static"]), num(c["of"]), num(c["served_switch"]), num(c["of"]), num(c["D_numerator"]),
            num(c["D"], 4), "разброса нет" if same else "[%s; %s]" % (num(c["D_interval"][0], 4), num(c["D_interval"][1], 4))))
    c = t["C"]
    out += ["", "**C = %s из %s = %s, интервал [%s; %s].** %s Номер блока с меньшим значением: %s." % (
                num(c["numerator"]), num(c["of"]), num(c["C"], 4), num(c["interval"][0], 4), num(c["interval"][1], 4),
                " ".join("Блоков, где разность равна %s из 40: %d." % (k, v) for k, v in c["blocks_by_value"].items()), ", ".join(map(str, c["blocks_below_38"])) or "нет"),
            "Интервал: %s повторных выборок целых блоков, `random.Random(%d)`, значения с номерами %d и %d." % (
                num(t["bootstrap"]["replicates"]), t["bootstrap"]["seed"], *t["bootstrap"]["ranks"]), "",
            "## Оба клиента при смене", "",
            "| Способ исследуемого клиента | Клиент | Потери из %s | Без ответа в срок | Пропуск запуска | Испытаний с потерями из 30 "
            "| Потерь подряд, не больше | Неудачи соединения / начатые соединения |" % num(t["ways"]["cached_ip"]["of"]),
            "|---|---|---:|---:|---:|---:|---:|---:|"]
    for st in STRATEGIES:
        for role in ROLES:
            r = t["ways"][st][role]
            out.append("| %s | %s | %s | %d | %d | %d | %d | %s / %s |" % (
                NAMES[st], CLIENTS[role], num(r["lost"]), r["no_answer"], r["skipped"], r["runs_with_loss"], r["longest_row"],
                num(r["failed_attempts"]), num(r["attempts"])))
    g = t["regular_total"]
    out += ["", "Штатный клиент: без смены обслужено %s из %s, при смене потеряно %d из %s (%s %%). Из них без ответа в срок %d, пропусков запуска %d." % (
                num(g["served_static"]), num(g["of"]), g["lost"], num(g["of"]), num(100 * g["share"], 2), g["no_answer"], g["skipped"]),
            "Испытаний со сменой %d: без потерь %d, с потерями %d." % (g["runs"], g["runs_without_loss"], g["runs_with_loss"]), "",
            "## Восстановление доступа при смене", "",
            "Все три времени измерены до конца первого успешного обращения после первой потери. T_b отсчитано от конца",
            "переключения, T_f от начала первой потери, T_e от её конца. У пропуска запуска началом считается плановое время, а",
            "конца нет, поэтому T_e может быть у меньшего числа испытаний. В ячейке сначала число испытаний, затем наименьшее,",
            "медиана и наибольшее, мс. Если доступ не восстановился, известна только нижняя граница от конца переключения.", "",
            "| Способ | Клиент | Испытаний: без потерь / восстановлен / нет | T_b | T_f | T_e | Нижняя граница |", "|---|---|---|---|---|---|---|"]
    for st in STRATEGIES:
        for role in ROLES:
            r = t["ways"][st][role]
            s = r["status"]
            out.append("| %s | %s | %d / %d / %d | %s | %s | %s | %s |" % (
                NAMES[st], CLIENTS[role], s["no_disruption"], s["recovered"], s["censored"], times(r["T_b_ms"]), times(r["T_f_ms"]),
                times(r["T_e_ms"]), "нет" if not r["not_before_ms"]["n"] else "%s–%s" % (
                    num(r["not_before_ms"]["min_ms"], 1), num(r["not_before_ms"]["max_ms"], 1))))
    out += ["", "## Разрешение имени и длительность успешных обращений исследуемого клиента при смене", "",
            "| Способ | Вызовов во всех 30 испытаниях, по 60 моментов | Из них в окне | Медиана длительности в окне, мс | Испытаний с успехом из 30 |",
            "|---|---:|---:|---:|---:|"]
    for st in STRATEGIES:
        r = t["ways"][st]["probe"]
        out.append("| %s | %s | %s | %s | %d |" % (NAMES[st], num(r["name_calls"]), num(r["name_calls_in_window"]),
                                                   num(r["latency_median_ms"], 6), r["runs_with_success"]))
    a, s = t["all_moments"], t["switch"]
    o = a["outcomes"]
    gw, ev, way = t["gateway_calls"], t["each_runs"], t["gateway_way_runs"]
    reg, during = t["regular_client"], t["regular_client"]["gateway_call_during_switch"]
    out += ["", "Пять поздних завершений уже учтённых вызовов в этот счёт не входят." if ev["late_names"]["n"] == 5 else "", "",
            "## Серия целиком", "",
            "- Испытаний: назначено %d, исполнено %d, технических отказов %d, не начато %d. Полных блоков %d из %d, пар %d." % (
                t["runs"]["assigned"], t["runs"]["executed"], t["runs"]["technical_failure"], t["runs"]["not_started"],
                t["runs"]["blocks_complete"], t["runs"]["blocks_planned"], t["runs"]["pairs"]),
            "- Проверка архива: `%s`, файлов с контрольной суммой %s." % (t["runs"]["verify"], num(t["runs"]["files_with_checksum"]))] + ([
            "- Часы узла и клиентов согласованы с неопределённостью %s и %s мкс (исследуемый и штатный клиент), предел 5 мс." % (
                num(t["clock_uncertainty_us"]["probe"], 1), num(t["clock_uncertainty_us"]["legit"], 1))] if t["clock_uncertainty_us"] else []) + [
            "- Плановых моментов %s: успешно %s (напрямую %s, через шлюз %s), срок истёк %s, пропусков из-за занятости %s, пропусков из-за опоздания %s." % (
                num(a["planned"]), num(o["ok"]), num(a["ok_direct"]), num(a["ok_gateway"]), num(o.get("deadline_exceeded", 0)),
                num(o.get("skipped_busy", 0)), num(o.get("skipped_late", 0))),
            "- До отметки 10 с: %s." % ("в каждом из восьми условий у обоих клиентов успешны все 600 моментов"
                                         if set(map(tuple, t["before_10s"].values())) == {(600, 600)} else "есть потери"),
            "- Переключение: %d испытаний, от %s до %s мс, медиана %s мс по ближайшему рангу (полусумма средних %s), дольше 200 мс %d." % (
                s["runs"], num(s["min_ms"], 1), num(s["max_ms"], 1), num(s["median_nearest_rank_ms"], 1), num(s["median_half_sum_ms"], 1), s["over_200_ms"]),
            "- После отметки 10 с программа просыпалась не позже чем через %s мс, первая команда уходила не позже чем через %s мс." % (
                num(s["wake_after_mark_max_ms"], 6), num(s["first_command_after_mark_max_ms"], 6)), "",
            "## Подробности по способам (описательно, после сбора)", ""]
    for x in t["cached_ip_successes_in_window"]:
        out.append("- Прежний адрес: за всё окно удалось одно обращение, блок %d. Оно стартовало спустя %s мс от запуска первой команды, экземпляр %s дал ответ за %s мс, до завершения команды оставалось ещё %s мс." % (
            x["block"], num(x["after_first_command_start_ms"], 2), x["responder"], num(x["duration_ms"], 3), num(x["before_first_command_end_ms"], 2)))
    old = t["old_address_after_switch"]
    out += ["- Обращения по прежнему адресу после конца переключения: %s, успешных %d (прежний адрес); %d, успешных %d (обновление после неудачи)." % (
                num(old["cached_ip"]["started"]), old["cached_ip"]["ok"], old["refresh_after_failure"]["started"], old["refresh_after_failure"]["ok"]),
            "- Обновление после неудачи: одинаковый ход у %s испытаний (%s)." % (
                "всех 30" if len(t["refresh_runs"]) == 1 else "не всех", "; ".join("%s: %d" % (course(key), number) for key, number in t["refresh_runs"].items())),
            "- Обновление перед каждым обращением: испытаний без потерь %d, с потерями %d. Среди испытаний без потерь в %d из %d ни одно обращение не пришлось на переключение." % (
                ev["without_loss"], ev["with_loss"], ev["without_loss_and_no_action_during_switch"], ev["without_loss"]),
            "  Неудачных действий %d, все на первом моменте окна: %s. Адрес к сроку: %s." % (
                ev["failed_actions"], "да" if ev["failed_on_first_moment"] == ev["failed_actions"] else "нет",
                ", ".join("%s: %d" % kv for kv in ev["address_received_before_deadline"].items())),
            "  Поздних завершений разрешения имени %d, %s–%s мс. Испытаний, где разрешение началось во время переключения, %d, с потерями из них %d. Остальных %d, с потерями %d." % (
                ev["late_names"]["n"], num(ev["late_names"]["min_ms"], 1), num(ev["late_names"]["max_ms"], 1),
                ev["name_call_started_in_switch"]["runs"], ev["name_call_started_in_switch"]["with_loss"],
                ev["no_name_call_in_switch"]["runs"], ev["no_name_call_in_switch"]["with_loss"]),
            "- Через шлюз: испытаний без потерь %d, с потерями %d (по %d–%d). Обращение шлюза не короче 1 с было в %d из них." % (
                way["runs_without_loss"], len(way["losses_per_run"]), min(way["losses_per_run"]), max(way["losses_per_run"]), way["runs_with_long_call"]),
            "  Самое короткое T_f равно %s мс. В этом испытании первой потерей стал %s, прошлое обращение заняло %s мс с исходом `%s`." % (
                num(way["shortest_T_f"]["ms"], 1), "пропуск запуска" if way["shortest_T_f"]["first_loss"].startswith("skipped") else way["shortest_T_f"]["first_loss"],
                num(way["shortest_T_f"]["previous_action_ms"], 1), way["shortest_T_f"]["previous_outcome"]), "",
            "## Обращения шлюза к службе", "",
            "- Всего %s: короче 50 мс %s, от 50 мс до 1 с %d, не короче 1 с %d. С кодом 200 %s, с кодом 503 %d." % (
                num(gw["n"]), num(gw["below_50ms"]), gw["from_50ms_to_1s"], gw["at_least_1s"], num(gw["code_200"]), gw["code_503"]),
            "- Долгие с кодом 200: %d, %s–%s мс, ответил %s. Долгие с кодом 503: %d за %s–%s мс и ещё %s мс." % (
                gw["long_by_code"]["200"]["n"], num(gw["long_by_code"]["200"]["min"], 1), num(gw["long_by_code"]["200"]["max"], 1), ", ".join(gw["long_200_backends"]),
                gw["long_503_near_1s"]["n"], num(gw["long_503_near_1s"]["min"], 3), num(gw["long_503_near_1s"]["max"], 3),
                ", ".join(num(x, 3) for x in gw["long_503_others"])),
            "- Во время переключения начались %d долгих из %d, до его границ не меньше %s мс. С первым моментом окна связаны %d. Запрос штатного клиента вызвал %d, исследуемого %d." % (
                gw["long_started_inside_switch"], gw["at_least_1s"], num(gw["long_nearest_to_switch_edge_ms"], 1), gw["long_from_first_moment"],
                gw["long_by_client"].get("legit", 0), gw["long_by_client"].get("probe", 0)),
            "- Потери штатного клиента: при долгом ответе 200 потеряно %d (испытаний %d), при долгом ответе 503 потеряно %d (испытаний %d)." % (
                reg["losses_in_runs_with_long_200"]["lost"], reg["losses_in_runs_with_long_200"]["runs"],
                reg["losses_in_runs_with_long_503"]["lost"], reg["losses_in_runs_with_long_503"]["runs"]),
            "- Способ «через шлюз»: испытаний с потерями штатного клиента %d. В %d из них долгое обращение вызвал исследуемый клиент, там потеряно %d из %d." % (
                reg["gateway_way"]["runs_with_loss"], reg["gateway_way"]["started_by_investigated"], reg["gateway_way"]["regular_losses_there"], reg["gateway_way"]["regular_losses_all"]),
            "- Испытаний, где обращение шлюза началось во время переключения, %d: с долгим обращением и потерями %d, без потерь %d. Остальных %d, без потерь %d." % (
                during["runs_with_call_started_in_switch"], during["with_long_and_loss"], during["with_no_loss"], during["runs_without_such_call"], during["without_no_loss"]),
            "- Наибольшая длительность обращения шлюза: %s мс там, где при смене штатный клиент ничего не потерял, %s мс без смены." % (
                num(gw["max_ms_switch_runs_without_regular_loss"], 3), num(gw["max_ms_static_runs"], 3)),
            "- Самая поздняя потеря после конца переключения: %s с при работе через шлюз, %s с при прямом обращении с обновлением адреса." % (
                num(t["latest_loss_after_switch_s"]["gateway_flows"], 3), num(t["latest_loss_after_switch_s"]["refresh_and_each"], 3)),
            "", "Откуда взялись задержки в 2,5 с, пока неизвестно.", ""]
    return "\n".join(out).replace("\n\n\n", "\n\n")


def texts(series_dir: Path) -> dict:
    result, lines = analyse(series_dir)
    return {"pairs.csv": csv_text(lines), "tables.json": json.dumps(result, ensure_ascii=False, indent=1) + "\n",
            "TABLES.md": to_markdown(result)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--series-dir", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    args = parser.parse_args(argv)
    made = texts(args.series_dir)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    for name in made:
        if (args.out_dir / name).exists():
            raise SystemExit("файл уже есть: %s" % (args.out_dir / name))
    for name, text in made.items():
        (args.out_dir / name).write_bytes(text.encode("utf-8"))
    print("записано: %s" % ", ".join(made))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
