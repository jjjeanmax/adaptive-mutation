"""Второй пересчёт серий статьи 1 по исходным журналам, написанный отдельно от остальных программ.

    python3 -B crosscheck/recount_blind.py --series-dir <архив>/main --out ФАЙЛ.json

Программа написана 1 января 2027 года по определениям величин, без чтения metrics.py, tables.py и
готовых сводок. Это второй расчёт по тем же журналам, а не проверка опыта другими людьми. После
сравнения в ней изменено только то, как указываются папки. Читает журналы испытаний, manifest.json,
plan.json и файлы CSV ранней серии; готовые сводки не открывает. Все времена основной серии хранятся
целыми наносекундами, чтобы сравнения были точными. Только стандартная библиотека.

Итог: файл с числами; на экран выводятся проверки целости и запасные толкования. Сравнение с
results/main_51331828409/tables.json делает compare_blind.py.
"""
import argparse
import csv
import hashlib
import json
import math
import os
import random
import statistics
import sys
import time
from collections import Counter
from decimal import Decimal
from pathlib import Path

MAIN = ""                         # папка основной серии внутри архива; задаёт count()
EARLY = str(Path(__file__).resolve().parents[2] / "results")

STRATEGIES = ("cached_ip", "refresh_after_failure", "resolve_each_request", "gateway")
MODES = ("static", "switch")
CLIENTS = ("probe", "legit")
ADDRESS = {"172.28.100.11": "A", "172.28.100.12": "B"}
OLD_ADDRESS = "172.28.100.11"

SEC = 10 ** 9
WINDOW_FROM = 10 * SEC
WINDOW_TO = 30 * SEC
LONG_NS = 1000 * 10 ** 6          # «длинное» обращение шлюза: от 1000 мс
SHORT_NS = 50 * 10 ** 6

BOOT_SEED = 2026110101
BOOT_REPEATS = 5000

problems = []                     # сюда попадает всё, что не сошлось с ожидаемым устройством журналов


def expect(condition, text):
    if not condition:
        problems.append(text)


# ---------------------------------------------------------------- общие помощники

def load_json(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def load_jsonl(path, **options):
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line, **options) for line in handle if line.strip()]


def load_csv(path):
    with open(path, encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def ms(ns):
    """Наносекунды -> миллисекунды (6 знаков = точность до наносекунды)."""
    return None if ns is None else round(ns / 1e6, 6)


def rank_median(values):
    """Медиана по ближайшему рангу: значение с номером ceil(n/2), нумерация с 1."""
    ordered = sorted(values)
    return ordered[(len(ordered) + 1) // 2 - 1] if ordered else None


def summary_ms(values):
    """[n, min, median, max] в мс."""
    if not values:
        return [0, None, None, None]
    return [len(values), ms(min(values)), ms(rank_median(values)), ms(max(values))]


def is_ok(moment):
    return moment["outcome"] == "ok"


def moment_time(moment):
    """«Время момента»: конец действия у допущенного, плановое время у пропущенного."""
    return moment["end_mono_ns"] if moment["admitted"] else moment["scheduled_mono_ns"]


def moment_begin(moment):
    """Начало действия у допущенного, плановое время у пропущенного."""
    return moment["start_mono_ns"] if moment["admitted"] else moment["scheduled_mono_ns"]


def in_window(moment):
    return WINDOW_FROM <= moment["scheduled_offset_ns"] < WINDOW_TO


# ---------------------------------------------------------------- основная серия: чтение

class Call:
    """Одно обращение шлюза к службе в монотонных часах прогона."""
    __slots__ = ("start", "end", "latency", "status", "backend")

    def __init__(self, line, wall_minus_mono):
        self.latency = int(Decimal(line["latency_ms"]) * 10 ** 6)
        self.end = int(Decimal(line["ts"]) * SEC) - wall_minus_mono
        self.start = self.end - self.latency
        self.status = line["status"]
        self.backend = line["backend"]


class Run:
    """Один прогон основной серии."""

    def __init__(self, run_id):
        folder = MAIN + "/runs/" + run_id + "/"
        doc = load_json(folder + "run.json")
        task = doc["assignment"]
        self.id = run_id
        self.strategy, self.mode, self.block = task["strategy"], task["mode"], task["block"]
        self.status = doc["status"]
        self.t0 = doc["t0_mono_ns"]
        self.task = task
        expect(doc["run_id"] == run_id == task["run_id"], run_id + ": имя папки и run.json расходятся")

        event = doc["intervention"]
        self.commands = event["commands"]
        self.requested_start = event.get("actual_start_mono_ns")
        if self.mode == "switch":
            expect(len(self.commands) == 3, run_id + ": в смене не три команды")
            self.a = self.commands[0]["start_mono_ns"]
            self.b = self.commands[2]["end_mono_ns"]
            expect(self.commands[0]["rc"] == 0 and self.commands[2]["rc"] == 0,
                   run_id + ": первая или третья команда смены завершилась с ошибкой")
        else:
            expect(not self.commands, run_id + ": в режиме static есть команды")
            self.a = self.b = event["actual_start_mono_ns"]

        pairs = [doc["clock_pair_start"], doc["clock_pair_end"]]
        self.moments, self.resolver = {}, {}
        for client in CLIENTS:
            lines = load_jsonl(folder + client + ".jsonl")
            kinds = [line["type"] for line in lines]
            expect(kinds == ["header"] + ["slot"] * 60 + ["footer"], run_id + "/" + client + ": состав строк")
            body = lines[1:-1]
            expect([m["slot"] for m in body] == list(range(60)), run_id + "/" + client + ": номера моментов")
            expect(all(m["scheduled_mono_ns"] == self.t0 + m["scheduled_offset_ns"] for m in body),
                   run_id + "/" + client + ": плановое время")
            expect(all(m["admitted"] == (m["start_mono_ns"] is not None and m["end_mono_ns"] is not None)
                       for m in body), run_id + "/" + client + ": времена допущенных")
            expect(all(abs(m["duration_ms"] * 1e6 - (m["end_mono_ns"] - m["start_mono_ns"])) < 1
                       for m in body if m["admitted"]), run_id + "/" + client + ": duration_ms")
            self.moments[client] = body
            self.resolver[client] = load_jsonl(folder + client + "_resolver.jsonl")
            pairs += [lines[0]["clock_pair_start"], lines[-1]["clock_pair_end"]]

        # Часы: у каждой пары настенное время снято между двумя монотонными. Берётся самая узкая
        # пара прогона (наименьшая неопределённость); расхождение шести пар хранится для проверки.
        offsets = [(p[2] - p[0], p[1] - (p[0] + p[2]) // 2) for p in pairs]
        self.clock_width, self.wall_minus_mono = min(offsets)
        self.clock_spread = max(o for _, o in offsets) - min(o for _, o in offsets)
        self.start_pair_shift = offsets[0][1] - self.wall_minus_mono
        self.end_pair_shift = offsets[1][1] - self.wall_minus_mono
        self.calls = [Call(line, self.wall_minus_mono)
                      for line in load_jsonl(folder + "gateway.slice.jsonl", parse_float=Decimal)]
        self.target_lines = {name: load_jsonl(folder + "target_" + name + ".slice.jsonl") for name in "AB"}

    def window(self, client):
        return [m for m in self.moments[client] if in_window(m)]

    def losses(self, client):
        """Потери в окне."""
        return [m for m in self.window(client) if not is_ok(m)]

    def slot_resolutions(self, client):
        """Вызовы разрешения имени, сделанные моментами (без подготовительных и late_completion)."""
        return [r for r in self.resolver[client] if r["type"] == "resolution" and r["purpose"] != "setup"]

    def long_calls(self):
        return [c for c in self.calls if c.latency >= LONG_NS]

    def through_gateway(self):
        """Клиенты этого прогона, чьи запросы идут через шлюз."""
        return ("legit", "probe") if self.strategy == "gateway" else ("legit",)

    def started_in_switch(self, ns):
        return self.a <= ns <= self.b


def check_sources(runs):
    """Сверка с планом и контрольными суммами из manifest.json."""
    plan = load_json(MAIN + "/plan.json")
    manifest = load_json(MAIN + "/manifest.json")
    tasks = {row["run_id"]: row for row in plan}
    expect(len(plan) == 240 and set(tasks) == {r.id for r in runs}, "прогоны не совпали с plan.json")
    for run in runs:
        expect(all(run.task[key] == value for key, value in tasks[run.id].items()), run.id + ": не по плану")
    rows = {row["run_id"]: row for row in manifest["assignments"]}
    expect(set(rows) == set(tasks), "прогоны не совпали с manifest.json")
    hashed = 0
    for run in runs:
        expect(rows[run.id]["status"] == run.status == "executed", run.id + ": прогон не выполнен")
        for name, digest in rows[run.id]["files"].items():
            with open(MAIN + "/runs/" + run.id + "/" + name, "rb") as handle:
                expect(hashlib.sha256(handle.read()).hexdigest() == digest, run.id + "/" + name + ": SHA-256")
            hashed += 1
    return hashed


# ---------------------------------------------------------------- основная серия: счёт

def bootstrap(series):
    """Интервалы сумм: один набор номеров блоков на все величины повтора."""
    generator = random.Random(BOOT_SEED)
    sums = {name: [] for name in series}
    for _ in range(BOOT_REPEATS):
        picked = [generator.randrange(30) for _ in range(30)]
        for name, values in series.items():
            sums[name].append(sum(values[i] for i in picked))
    bounds = {}
    for name, values in sums.items():
        values.sort()
        bounds[name] = [values[125 - 1], values[4875 - 1]]
    return bounds


def longest_loss(moments):
    best = current = 0
    for moment in moments:
        current = 0 if is_ok(moment) else current + 1
        best = max(best, current)
    return best


def count_window(group, client):
    """Строка таблицы окна для одного способа, режима и клиента (30 прогонов)."""
    windows = [run.window(client) for run in group]
    flat = [m for w in windows for m in w]
    outcomes = Counter(m["outcome"] for m in flat)
    attempts = [m for m in flat if m["admitted"] and m["http_attempted"]]
    answered = Counter(m["responder_instance"] for m in flat if is_ok(m))
    expect(set(answered) <= {"A", "B"}, "ответ неизвестной службы")
    medians = []
    for w in windows:
        durations = [m["end_mono_ns"] - m["start_mono_ns"] for m in w if is_ok(m)]
        if durations:
            medians.append(rank_median(durations))
    window_slots = {m["slot"] for m in flat}
    calls = [r for run in group for r in run.slot_resolutions(client)]
    known = ("ok", "deadline_exceeded", "skipped_busy", "skipped_late")
    return {
        "planned": len(flat),
        "ok": outcomes["ok"],
        "deadline_exceeded": outcomes["deadline_exceeded"],
        "skipped_busy": outcomes["skipped_busy"],
        "skipped_late": outcomes["skipped_late"],
        "other": sum(n for name, n in outcomes.items() if name not in known),
        "runs_with_loss": sum(1 for w in windows if any(not is_ok(m) for m in w)),
        "max_consecutive_loss": max(longest_loss(w) for w in windows),
        "attempted": len(attempts),
        "attempted_failed": sum(1 for m in attempts if not is_ok(m)),
        "resolver_calls_60": len(calls),
        "resolver_calls_window": sum(1 for r in calls if r["slot"] in window_slots),
        "latency_median_ms": ms(rank_median(medians)),
        "runs_with_success": len(medians),
        "ok_by_A": answered["A"],
        "ok_by_B": answered["B"],
    }


def first_loss(run, client):
    """(первая потеря после начала смены, первый успех с большим номером); чего нет - None."""
    moments = run.moments[client]
    for index, moment in enumerate(moments):
        if not is_ok(moment) and moment_time(moment) >= run.a:
            return moment, next((m for m in moments[index + 1:] if is_ok(m)), None)
    return None, None


def recovery(group, client):
    counts = Counter()
    t_b, t_f, t_e, lower = [], [], [], []
    skipped_first = 0
    for run in group:
        loss, success = first_loss(run, client)
        if loss is None:
            counts["none"] += 1
            continue
        if not loss["admitted"]:
            skipped_first += 1
        if success is None:
            counts["censored"] += 1
            lower.append(run.t0 + 30 * SEC - run.b)
            continue
        counts["recovered"] += 1
        r = success["end_mono_ns"]
        t_b.append(r - run.b)
        t_f.append(r - moment_begin(loss))
        if loss["admitted"]:
            t_e.append(r - loss["end_mono_ns"])
    return {
        "none": counts["none"], "recovered": counts["recovered"], "censored": counts["censored"],
        "T_b": summary_ms(t_b), "T_f": summary_ms(t_f), "T_e": summary_ms(t_e),
        "lower_b": [len(lower), ms(min(lower)) if lower else None, ms(max(lower)) if lower else None],
        "first_loss_skipped": skipped_first,
    }


def match_calls(run):
    """Сопоставление обращений шлюза с запросами клиентов: шлюз однопоточный, поэтому
    k-е по порядку обращение отвечает k-му по времени начала запросу.
    Возвращает список (обращение, клиент, момент)."""
    asked = [(m["start_mono_ns"], client, m) for client in run.through_gateway()
             for m in run.moments[client] if m["admitted"] and m["http_attempted"]]
    asked.sort(key=lambda row: row[0])
    calls = sorted(run.calls, key=lambda c: c.end)
    expect(len(asked) == len(calls), run.id + ": число обращений шлюза и запросов не совпало")
    matched = []
    for call, (begin, client, moment) in zip(calls, asked):
        good = call.start >= begin - 20000
        if is_ok(moment):
            good = good and call.end <= moment["end_mono_ns"] + 20000 and call.status == 200 \
                and call.backend == moment["responder_instance"]
        expect(good, "%s: обращение шлюза не подошло к запросу %s/%d" % (run.id, client, moment["slot"]))
        matched.append((call, client, moment))
    return matched


def nearest_request(run, call):
    """Второй способ привязки: ближайшее перед обращением начало запроса через шлюз."""
    rows = [(call.start - m["start_mono_ns"], client, m["slot"]) for client in run.through_gateway()
            for m in run.moments[client] if m["admitted"] and m["start_mono_ns"] <= call.start]
    rows.sort()
    return rows


def count_main():
    run_ids = sorted(name for name in os.listdir(MAIN + "/runs") if os.path.isdir(MAIN + "/runs/" + name))
    runs = [Run(run_id) for run_id in run_ids]
    hashed = check_sources(runs)
    table = {(r.strategy, r.mode, r.block): r for r in runs}
    blocks = sorted({r.block for r in runs})
    expect(blocks == list(range(1, 31)), "номера блоков не 1..30")

    def group(strategy, mode):
        return [table[strategy, mode, block] for block in blocks]

    switch_runs = [r for r in runs if r.mode == "switch"]
    static_runs = [r for r in runs if r.mode == "static"]
    out = {}

    # --- общие счётчики по всем 60 моментам
    everything = [(r, client, m) for r in runs for client in CLIENTS for m in r.moments[client]]
    outcomes = Counter(m["outcome"] for _, _, m in everything)
    via_gateway = sum(1 for r, client, m in everything if is_ok(m) and client in r.through_gateway())
    out["runs"] = len(runs)
    out["blocks_complete"] = sum(
        1 for block in blocks
        if all((s, mode, block) in table and all(len(table[s, mode, block].moments[c]) == 60 for c in CLIENTS)
               for s in STRATEGIES for mode in MODES))
    out["planned_moments"] = len(everything)
    out["ok_all"] = outcomes["ok"]
    out["ok_direct"] = outcomes["ok"] - via_gateway
    out["ok_gateway"] = via_gateway
    out["deadline_exceeded_all"] = outcomes["deadline_exceeded"]
    out["skipped_busy_all"] = outcomes["skipped_busy"]
    out["skipped_late_all"] = outcomes["skipped_late"]
    out["other_outcomes_all"] = len(everything) - sum(
        outcomes[name] for name in ("ok", "deadline_exceeded", "skipped_busy", "skipped_late"))

    # --- до 10 с и окно
    out["before10"], out["window"] = {}, {}
    for strategy in STRATEGIES:
        for mode in MODES:
            for client in CLIENTS:
                name = strategy + "/" + mode + "/" + client
                early_part = [m for r in group(strategy, mode) for m in r.moments[client]
                              if m["scheduled_offset_ns"] < WINDOW_FROM]
                out["before10"][name] = [sum(map(is_ok, early_part)), len(early_part)]
                out["window"][name] = count_window(group(strategy, mode), client)

    # --- D и C
    def served(strategy, mode, client, block):
        return sum(map(is_ok, table[strategy, mode, block].window(client)))

    series = {}
    for strategy in STRATEGIES:
        for client in CLIENTS:
            series[strategy + "/" + client] = [
                served(strategy, "static", client, block) - served(strategy, "switch", client, block)
                for block in blocks]
    by_block = [x - y for x, y in zip(series["cached_ip/probe"], series["refresh_after_failure/probe"])]
    bounds = bootstrap({**series, "C": by_block})
    out["D"] = {name: {"sum": sum(values), "ci": bounds[name]} for name, values in series.items()}
    out["C"] = {"sum": sum(by_block), "ci": bounds["C"], "by_block": by_block}

    # --- переключение
    lengths = sorted(r.b - r.a for r in switch_runs)
    half = len(lengths) // 2
    requested = [r.requested_start - (r.t0 + WINDOW_FROM) for r in switch_runs if r.requested_start is not None]
    out["switch"] = {
        "n": len(lengths), "min_ms": ms(lengths[0]), "max_ms": ms(lengths[-1]),
        "median_nearest_ms": ms(rank_median(lengths)),
        "median_mid_ms": ms((lengths[half - 1] + lengths[half]) / 2),
        "over_200_ms": sum(1 for x in lengths if x > 200 * 10 ** 6),
        "first_command_delay_max_ms": ms(max(r.a - (r.t0 + WINDOW_FROM) for r in switch_runs)),
        "requested_delay_max_ms": ms(max(requested)) if requested else None,
    }

    # --- старый адрес после конца смены
    out["old_address"] = {}
    for strategy in ("cached_ip", "refresh_after_failure"):
        rows = [m for r in group(strategy, "switch") for m in r.moments["probe"]
                if m["admitted"] and m["start_mono_ns"] > r.b and m["attempted_ip"] == OLD_ADDRESS]
        out["old_address"][strategy] = [len(rows), sum(map(is_ok, rows))]

    # --- единственный успех способа cached_ip при смене
    hits = [(r, m) for r in group("cached_ip", "switch") for m in r.window("probe") if is_ok(m)]
    expect(len(hits) == 1, "успехов cached_ip/switch в окне не один, а %d" % len(hits))
    run, moment = hits[0]
    first_end = run.commands[0]["end_mono_ns"]
    out["cached_single_success"] = {
        "block": run.block, "slot": moment["slot"],
        "start_after_a_ms": ms(moment["start_mono_ns"] - run.a),
        "duration_ms": ms(moment["end_mono_ns"] - moment["start_mono_ns"]),
        "before_first_command_end_ms": ms(first_end - moment["end_mono_ns"]),
        "responder": moment["responder_instance"],
    }
    alt_single = ms(first_end - moment["start_mono_ns"])

    stages = Counter(m["deadline_stage"] for r in group("cached_ip", "switch") for m in r.window("probe")
                     if m["outcome"] == "deadline_exceeded")
    out["cached_deadline_stages"] = {str(stage): n for stage, n in sorted(stages.items(), key=str)}

    # --- refresh_after_failure: сколько прогонов по одному образцу
    pattern = 0
    for r in group("refresh_after_failure", "switch"):
        seen = Counter(m["outcome"] for m in r.window("probe"))
        slots = {m["slot"] for m in r.window("probe")}
        calls = [x for x in r.slot_resolutions("probe") if x["slot"] in slots]
        lost = sum(n for name, n in seen.items() if name != "ok")
        pattern += seen["deadline_exceeded"] == 1 and seen["skipped_busy"] == 1 and lost == 2 and len(calls) == 1
    out["refresh_runs_pattern"] = pattern

    # --- resolve_each_request при смене
    each = group("resolve_each_request", "switch")
    each_loss = [r for r in each if r.losses("probe")]
    each_clean = [r for r in each if not r.losses("probe")]
    failed = [(r, m) for r in each for m in r.window("probe") if m["admitted"] and not is_ok(m)]
    late = [x for r in each for x in r.resolver["probe"] if x["type"] == "late_completion"]
    inside = [r for r in each
              if any(r.started_in_switch(x["start_mono_ns"]) for x in r.slot_resolutions("probe"))]
    outside = [r for r in each if r not in inside]
    got = Counter("none" if m["resolved_ip"] is None else ADDRESS[m["resolved_ip"]] for _, m in failed)
    late_ns = [x["end_mono_ns"] - x["start_mono_ns"] for x in late]
    out["each"] = {
        "runs_no_loss": len(each_clean), "runs_loss": len(each_loss),
        "losses_per_loss_run": [len(r.losses("probe")) for r in each_loss],
        "no_loss_runs_without_action_in_switch": sum(
            1 for r in each_clean
            if not any(m["admitted"] and m["start_mono_ns"] <= r.b and m["end_mono_ns"] >= r.a
                       for m in r.moments["probe"])),
        "failed_actions": len(failed),
        "failed_on_first_window_slot": sum(1 for r, m in failed if m["slot"] == r.window("probe")[0]["slot"]),
        "late_completions": {"n": len(late), "min_ms": ms(min(late_ns)) if late else None,
                             "max_ms": ms(max(late_ns)) if late else None,
                             "ips": sorted({x["next_resolved_ip"] for x in late})},
        "failed_with_resolved_ip": {"A": got["A"], "B": got["B"], "none": got["none"]},
        "runs_resolution_started_in_switch": len(inside),
        "of_them_with_loss": sum(1 for r in inside if r.losses("probe")),
        "runs_resolution_not_in_switch": len(outside),
        "of_them_with_loss_2": sum(1 for r in outside if r.losses("probe")),
    }

    # --- способ gateway, исследуемый клиент
    gate = group("gateway", "switch")
    gate_loss = [r for r in gate if r.losses("probe")]
    lost_counts = [len(r.losses("probe")) for r in gate_loss]
    out["gateway_probe"] = {
        "runs_no_loss": len(gate) - len(gate_loss), "runs_loss": len(gate_loss),
        "losses_min": min(lost_counts) if lost_counts else None,
        "losses_max": max(lost_counts) if lost_counts else None,
        "loss_runs_with_long_call": sum(1 for r in gate_loss if r.long_calls()),
    }

    # --- восстановление
    out["recovery"] = {s + "/" + c: recovery(group(s, "switch"), c) for s in STRATEGIES for c in CLIENTS}
    cases = []
    for r in gate:
        loss, success = first_loss(r, "probe")
        if loss is not None and success is not None:
            cases.append((success["end_mono_ns"] - moment_begin(loss), r.block, r, loss))
    shortest, _, run, loss = min(cases, key=lambda row: row[:2])
    previous = run.moments["probe"][loss["slot"] - 1]
    out["gateway_min_T_f_case"] = {
        "T_f_ms": ms(shortest), "first_loss_outcome": loss["outcome"],
        "previous_action_ms": ms(previous["end_mono_ns"] - previous["start_mono_ns"])
        if previous["admitted"] else None,
        "previous_outcome": previous["outcome"],
    }
    min_case_run = run.id

    # --- штатный клиент целиком (потери - по прогонам со сменой, в static их проверяем отдельно)
    lost = [m for r in switch_runs for m in r.losses("legit")]
    static_lost = sum(len(r.losses("legit")) for r in static_runs)
    lost_started = sum(1 for m in lost if m["admitted"])
    lost_skipped = sum(1 for m in lost if m["outcome"] in ("skipped_busy", "skipped_late"))
    legit_loss_runs = [r for r in switch_runs if r.losses("legit")]
    legit_clean_runs = [r for r in switch_runs if not r.losses("legit")]
    out["legit_total"] = {
        "ok_static": sum(is_ok(m) for r in static_runs for m in r.window("legit")),
        "ok_switch": sum(is_ok(m) for r in switch_runs for m in r.window("legit")),
        "lost": len(lost), "lost_started": lost_started, "lost_skipped": lost_skipped,
        "lost_other": len(lost) - lost_started - lost_skipped,
        "runs_without_loss": len(legit_clean_runs), "runs_with_loss": len(legit_loss_runs),
    }

    # --- обращения шлюза
    links = {}
    for r in runs:
        for call, client, moment in match_calls(r):
            if call.latency >= LONG_NS:
                links[r.id, call.end] = (client, moment["slot"])
    calls = [(r, c) for r in runs for c in r.calls]
    long_calls = [(r, c) for r, c in calls if c.latency >= LONG_NS]
    gaps = []
    for r, c in long_calls:
        rows = nearest_request(r, c)
        expect(links[r.id, c.end] == rows[0][1:], r.id + ": два способа привязки длинного обращения разошлись")
        gaps.append((rows[0][0], rows[1][0]))
    ok_long = [(r, c) for r, c in long_calls if c.status == 200]
    bad_long = [(r, c) for r, c in long_calls if c.status == 503]
    edge = [(min(abs(c.start - r.a), abs(r.b - c.start)), r, c) for r, c in long_calls]
    nearest_edge = min(edge, key=lambda row: row[0])
    by_client = Counter(links[r.id, c.end][0] for r, c in long_calls)
    statuses = Counter(c.status for _, c in calls)
    out["gateway_calls"] = {
        "n": len(calls),
        "below_50ms": sum(1 for _, c in calls if c.latency < SHORT_NS),
        "from_50_to_1000ms": sum(1 for _, c in calls if SHORT_NS <= c.latency < LONG_NS),
        "ge_1000ms": len(long_calls),
        "long_static": sum(1 for r, _ in long_calls if r.mode == "static"),
        "long_200": [len(ok_long), ms(min(c.latency for _, c in ok_long)), ms(max(c.latency for _, c in ok_long)),
                     sorted({c.backend for _, c in ok_long})],
        "long_503": [len(bad_long), ms(min(c.latency for _, c in bad_long)),
                     ms(max(c.latency for _, c in bad_long))],
        "long_503_list_ms": [ms(x) for x in sorted(c.latency for _, c in bad_long)],
        "code_200": statuses[200], "code_503": statuses[503],
        "long_started_inside_switch": sum(1 for r, c in long_calls
                                          if r.mode == "switch" and r.started_in_switch(c.start)),
        "min_distance_to_switch_edge_ms": round(nearest_edge[0] / 1e6, 3),
        "long_linked_first_window_slot": sum(
            1 for r, c in long_calls
            if links[r.id, c.end][1] == r.window(links[r.id, c.end][0])[0]["slot"]),
        "long_by_client": {"probe": by_client["probe"], "legit": by_client["legit"]},
        "max_ms_switch_runs_without_legit_loss": ms(max(c.latency for r in legit_clean_runs for c in r.calls)),
        "max_ms_static_runs": ms(max(c.latency for r in static_runs for c in r.calls)),
    }

    # --- потери штатного клиента по виду длинного обращения
    split = {200: [0, 0], 503: [0, 0]}
    for r in legit_loss_runs:
        kinds = sorted({c.status for c in r.long_calls()})
        expect(len(r.long_calls()) == 1, r.id + ": длинных обращений не одно")
        for kind in kinds:
            split[kind][0] += 1
            split[kind][1] += len(r.losses("legit"))
    out["legit_loss_split"] = {"runs_long_200": split[200][0], "lost_long_200": split[200][1],
                               "runs_long_503": split[503][0], "lost_long_503": split[503][1]}

    shared = [r for r in gate if r.losses("legit")]
    from_probe = [r for r in shared if any(links[r.id, c.end][0] == "probe" for c in r.long_calls())]
    out["gateway_way_probe_linked"] = {
        "runs_loss": len(shared), "runs_where_long_call_from_probe": len(from_probe),
        "legit_lost_in_them": sum(len(r.losses("legit")) for r in from_probe),
        "legit_lost_total": sum(len(r.losses("legit")) for r in shared),
    }

    # --- был ли запрос шлюза к службе начат внутри смены
    hit = [r for r in switch_runs if any(r.started_in_switch(c.start) for c in r.calls)]
    missed = [r for r in switch_runs if r not in hit]
    out["gateway_request_in_switch"] = {
        "runs_with_gateway_call_started_in_switch": len(hit),
        "of_them_with_long_call": sum(1 for r in hit if r.long_calls()),
        "of_them_with_legit_loss": sum(1 for r in hit if r.losses("legit")),
        "of_them_without_legit_loss": sum(1 for r in hit if not r.losses("legit")),
        "runs_without": len(missed),
        "runs_without_long_calls": sum(len(r.long_calls()) for r in missed),
        "runs_without_legit_loss": sum(1 for r in missed if r.losses("legit")),
    }

    # --- самая поздняя потеря после конца смены
    def latest(pairs):
        values = [(moment_begin(m) - r.b, r.id, m["slot"]) for r, client in pairs for m in r.moments[client]
                  if not is_ok(m) and moment_begin(m) > r.b]
        return max(values) if values else None

    direct = latest([(r, "probe") for s in ("refresh_after_failure", "resolve_each_request")
                     for r in group(s, "switch")])
    flows = latest([(r, "legit") for r in switch_runs] + [(r, "probe") for r in gate])
    out["latest_loss_after_b_s"] = {"direct_refresh_each": round(direct[0] / 1e9, 9),
                                    "gateway_flows": round(flows[0] / 1e9, 9)}

    # --- проверки журналов между собой (на числа не влияют)
    for r in runs:
        for client in CLIENTS:
            by_slot = {m["slot"] for m in r.moments[client] if m["resolved_this_action"]}
            by_log = [x["slot"] for x in r.slot_resolutions(client)]
            expect(len(by_log) == len(set(by_log)), r.id + ": два вызова разрешения в одном моменте")
            timed_out = {x["slot"] for x in r.slot_resolutions(client) if x["status"] != "ok"}
            expect(by_slot | timed_out == set(by_log), r.id + ": журнал разрешения и моменты расходятся")
        served_direct = sum(1 for m in r.moments["probe"] if is_ok(m)) if r.strategy != "gateway" else 0
        seen = sum(len(rows) for rows in r.target_lines.values())
        expect(seen >= served_direct + sum(1 for c in r.calls if c.status == 200),
               r.id + ": у служб записей меньше, чем успешных ответов")
    outside_loss = sum(1 for _, _, m in everything if not is_ok(m) and not in_window(m))

    def delays(rows):
        return ms(max(r.requested_start - (r.t0 + WINDOW_FROM) for r in rows))

    notes = {
        "файлов сверено по SHA-256": hashed,
        "потерь вне окна (до 10 с)": outside_loss,
        "потерь штатного клиента в static": static_lost,
        "исходы": dict(outcomes),
        "наибольшее расхождение пар часов в прогоне, нс": max(r.clock_spread for r in runs),
        "наибольшая ширина взятой пары часов, нс": max(r.clock_width for r in runs),
        "успех cached_ip: от НАЧАЛА действия до конца первой команды, мс": alt_single,
        "прогон наименьшего T_f": min_case_run,
        "задержка actual_start: смена / static, мс": [delays(switch_runs), delays(static_runs)],
        "обращение, ближайшее к краю смены": [
            nearest_edge[1].id, "сдвиг, мс, если брать только пару начала / конца run.json:",
            ms(nearest_edge[1].start_pair_shift), ms(nearest_edge[1].end_pair_shift)],
        "длинное обращение: до ближайшего запроса, мс (мин, макс); до второго (мин)": [
            ms(min(g[0] for g in gaps)), ms(max(g[0] for g in gaps)), ms(min(g[1] for g in gaps))],
        "прогоны без обращения внутри смены: всего; без длинных; без потерь штатного": [
            len(missed), sum(1 for r in missed if not r.long_calls()),
            sum(1 for r in missed if not r.losses("legit"))],
        "длинное обращение и потеря штатного в одних и тех же прогонах":
            {r.id for r, _ in long_calls} == {r.id for r in legit_loss_runs},
        "самые поздние потери": [direct, flows],
        "пересекающие начало смены обращения шлюза (начаты до a, кончены после)": sum(
            1 for r in switch_runs for c in r.calls if c.start < r.a <= c.end),
    }
    return out, notes


# ---------------------------------------------------------------- ранняя серия

def to_ns(text):
    return int(Decimal(text) * SEC)


def percentile_linear(values, share):
    ordered = sorted(values)
    position = (len(ordered) - 1) * share
    low = math.floor(position)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def mean_or_none(values):
    return round(statistics.fmean(values), 6) if values else None


def normal_interval(values, low=None, high=None):
    """Среднее ± 1,96*s/sqrt(n); s - выборочное стандартное отклонение (делитель n-1)."""
    if len(values) < 2:
        return None
    center = statistics.fmean(values)
    half = 1.96 * statistics.stdev(values) / math.sqrt(len(values))
    bounds = [center - half, center + half]
    if low is not None:
        bounds = [max(low, bounds[0]), min(high, bounds[1])]
    return [round(x, 6) for x in bounds]


def early_trial(path, begin, finish, events):
    """Один файл клиента ранней серии -> показатели испытания."""
    rows = load_csv(path)
    edges = {}
    for name in ("mutation_start", "mutation_complete"):
        found = [t for t, event in events if event == name and begin <= t <= finish]
        expect(len(found) == 1, path + ": " + name + " внутри испытания не одно")
        edges[name] = found[0]
    start, complete = edges["mutation_start"], edges["mutation_complete"]
    before, crossing, after = [], [], []
    for row in rows:
        action = {"s": to_ns(row["ts_start"]), "e": to_ns(row["ts_end"]), "ok": row["ok"] == "1",
                  "ms": float(row["latency_ms"])}
        expect(row["ok"] in ("0", "1"), path + ": поле ok")
        (before if action["e"] < start else after if action["s"] > complete else crossing).append(action)
    failures = [x for x in crossing + after if not x["ok"]]
    failures.sort(key=lambda x: x["s"])
    success = next((x for x in after if x["ok"]), None)
    recovered = bool(failures) and success is not None
    counter = [int(row["re_resolves"]) for row in rows if row.get("re_resolves") not in (None, "")]
    addresses = {row["attempted_ip"] for row in rows} if "attempted_ip" in rows[0] else None
    return {
        "rows": len(rows), "after": [sum(x["ok"] for x in after), len(after)],
        "before": [sum(x["ok"] for x in before), len(before)], "crossing": len(crossing),
        "failures": len(failures),
        "reresolves": max(counter) if counter else None, "addresses": addresses,
        "recovery": (success["e"] - complete) / 1e6 if recovered else None,
        "adaptation": (success["e"] - failures[0]["e"]) / 1e6 if recovered else None,
        "p95": percentile_linear([x["ms"] for x in before + crossing + after if x["ok"]], 0.95),
        "span": [min(x["s"] for x in before + crossing + after), max(x["e"] for x in before + crossing + after)],
    }


def count_early():
    manifest = load_csv(EARLY + "/run_manifest.csv")
    events = [(to_ns(row["ts"]), row["event"]) for row in load_csv(EARLY + "/mutations.csv")]
    names = {"cached": "agent_cached_", "adaptive": "agent_adaptive_", "legit": "legit_"}
    out, trials, checks, alternatives = {}, {}, 0, {}
    for row in manifest:
        begin, finish = to_ns(row["start_ts"]), to_ns(row["end_ts"])
        trial = early_trial(EARLY + "/" + names[row["scenario"]] + row["run_id"] + ".csv", begin, finish, events)
        trial.update(begin=begin, finish=finish, scenario=row["scenario"], id=row["run_id"])
        if row["mutation_requested_after_s"] == "5" and trial["rows"] == 60:
            trials.setdefault(row["scenario"], []).append(trial)
        elif row["mutation_requested_after_s"] == "2":
            checks += 1
        else:
            problems.append(row["run_id"] + ": испытание не подошло ни под одно правило")
    for scenario in ("cached", "adaptive", "legit"):
        group = trials[scenario]
        shares = [100 * t["after"][0] / t["after"][1] for t in group]
        recoveries = [t["recovery"] for t in group if t["recovery"] is not None]
        adaptations = [t["adaptation"] for t in group if t["adaptation"] is not None]
        if all(t["reresolves"] is not None for t in group):
            reresolves = mean_or_none([t["reresolves"] for t in group])
        elif scenario == "cached":
            # Столбца re_resolves нет. Клиент разрешает имя один раз до цикла; журнал это подтверждает:
            # во всех строках каждого испытания один и тот же адрес.
            reresolves = 0.0 if all(len(t["addresses"]) == 1 for t in group) else None
        else:
            reresolves = None     # у штатного клиента такого счётчика в журнале нет
        out[scenario] = {
            "runs": len(group),
            "mean_post_success_pct": mean_or_none(shares),
            "ci": normal_interval(shares, 0.0, 100.0),
            "mean_failures": mean_or_none([t["failures"] for t in group]),
            "mean_reresolves": reresolves,
            "runs_recovered": len(recoveries),
            "mean_recovery_ms": mean_or_none(recoveries),
            "recovery_ci": normal_interval(recoveries),
            "mean_adaptation_ms": mean_or_none(adaptations),
            "adaptation_ci": normal_interval(adaptations),
            "mean_p95_ms": mean_or_none([t["p95"] for t in group]),
            "before": [sum(t["before"][0] for t in group), sum(t["before"][1] for t in group)],
            "after": [sum(t["after"][0] for t in group), sum(t["after"][1] for t in group)],
            "runs_post_49_of_50": sum(1 for t in group if t["after"] == [49, 50]),
            "runs_post_49_of_49": sum(1 for t in group if t["after"] == [49, 49]),
        }
        alternatives[scenario] = {
            "состав «после»": dict(Counter("%d из %d" % tuple(t["after"]) for t in group)),
            "пересекающих действий": dict(Counter(t["crossing"] for t in group)),
            "неуспехов на испытание": dict(Counter(t["failures"] for t in group)),
            "наименьшая адаптация, мс": min(adaptations) if adaptations else None,
            "s с делителем n вместо n-1": [
                round(1.96 * statistics.pstdev(x) / math.sqrt(len(x)), 6) if x else None
                for x in (shares, recoveries, adaptations)],
            "полуширина с делителем n-1": [
                round(1.96 * statistics.stdev(x) / math.sqrt(len(x)), 6) if len(x) > 1 else None
                for x in (shares, recoveries, adaptations)],
        }
    out["checks_runs"] = checks
    with open(EARLY + "/gateway.jsonl", encoding="utf-8") as handle:
        out["gateway_log_lines"] = sum(1 for line in handle if line.strip())
    legit = trials["legit"]
    out["overlap_agent_legit"] = sum(
        1 for name in ("cached", "adaptive") for t in trials[name]
        if any(t["begin"] <= x["finish"] and x["begin"] <= t["finish"] for x in legit))
    alternatives["промежуток между концом последнего испытания агента и началом штатного, с"] = (
        min(x["begin"] for x in legit)
        - max(t["finish"] for n in ("cached", "adaptive") for t in trials[n])) / 1e9
    return out, alternatives


def count_pilot():
    out = {}
    for name in ("agent_cached.csv", "agent_adaptive.csv"):
        rows = load_csv(EARLY + "/" + name)
        good = [row["ok"] == "1" for row in rows]
        first = good.index(False) if False in good else len(good)
        if "re_resolves" in rows[0]:
            reresolves = max(int(row["re_resolves"]) for row in rows)
        else:                     # столбца нет; адрес во всех строках один - повторного разрешения не видно
            reresolves = 0 if len({row["ip"] for row in rows}) == 1 else None
        out[name] = {"rows": len(rows), "ok_before_first_failure": sum(good[:first]),
                     "failures": good.count(False), "ok_after_first_failure": sum(good[first:]),
                     "re_resolves": reresolves}
    return out


# ---------------------------------------------------------------- полнота ключей

WINDOW_KEYS = ("planned ok deadline_exceeded skipped_busy skipped_late other runs_with_loss max_consecutive_loss "
               "attempted attempted_failed resolver_calls_60 resolver_calls_window latency_median_ms "
               "runs_with_success ok_by_A ok_by_B")
EARLY_KEYS = ("runs mean_post_success_pct ci mean_failures mean_reresolves runs_recovered mean_recovery_ms "
              "recovery_ci mean_adaptation_ms adaptation_ci mean_p95_ms before after runs_post_49_of_50 "
              "runs_post_49_of_49")
MAIN_KEYS = {
    "": "runs blocks_complete planned_moments ok_all ok_direct ok_gateway deadline_exceeded_all skipped_busy_all "
        "skipped_late_all other_outcomes_all before10 window D C switch old_address cached_single_success "
        "cached_deadline_stages refresh_runs_pattern each gateway_probe recovery gateway_min_T_f_case legit_total "
        "gateway_calls legit_loss_split gateway_way_probe_linked gateway_request_in_switch latest_loss_after_b_s",
    "C": "sum ci by_block",
    "switch": "n min_ms max_ms median_nearest_ms median_mid_ms over_200_ms first_command_delay_max_ms "
              "requested_delay_max_ms",
    "old_address": "cached_ip refresh_after_failure",
    "cached_single_success": "block slot start_after_a_ms duration_ms before_first_command_end_ms responder",
    "each": "runs_no_loss runs_loss losses_per_loss_run no_loss_runs_without_action_in_switch failed_actions "
            "failed_on_first_window_slot late_completions failed_with_resolved_ip runs_resolution_started_in_switch "
            "of_them_with_loss runs_resolution_not_in_switch of_them_with_loss_2",
    "gateway_probe": "runs_no_loss runs_loss losses_min losses_max loss_runs_with_long_call",
    "gateway_min_T_f_case": "T_f_ms first_loss_outcome previous_action_ms previous_outcome",
    "legit_total": "ok_static ok_switch lost lost_started lost_skipped lost_other runs_without_loss runs_with_loss",
    "gateway_calls": "n below_50ms from_50_to_1000ms ge_1000ms long_static long_200 long_503 long_503_list_ms "
                     "code_200 code_503 long_started_inside_switch min_distance_to_switch_edge_ms "
                     "long_linked_first_window_slot long_by_client max_ms_switch_runs_without_legit_loss "
                     "max_ms_static_runs",
    "legit_loss_split": "runs_long_200 lost_long_200 runs_long_503 lost_long_503",
    "gateway_way_probe_linked": "runs_loss runs_where_long_call_from_probe legit_lost_in_them legit_lost_total",
    "gateway_request_in_switch": "runs_with_gateway_call_started_in_switch of_them_with_long_call "
                                 "of_them_with_legit_loss of_them_without_legit_loss runs_without "
                                 "runs_without_long_calls runs_without_legit_loss",
    "latest_loss_after_b_s": "direct_refresh_each gateway_flows",
}


def check_keys(result):
    def same(where, value, text):
        expect(list(value) == text.split(), "ключи " + where + ": " + str(list(value)))

    same("recount", result, "main early pilot")
    for name, text in MAIN_KEYS.items():
        same("main." + name, result["main"][name] if name else result["main"], text)
    flows = [s + "/" + m + "/" + c for s in STRATEGIES for m in MODES for c in CLIENTS]
    pairs = [s + "/" + c for s in STRATEGIES for c in CLIENTS]
    same("before10", result["main"]["before10"], " ".join(flows))
    same("window", result["main"]["window"], " ".join(flows))
    same("D", result["main"]["D"], " ".join(pairs))
    same("recovery", result["main"]["recovery"], " ".join(pairs))
    for value in result["main"]["window"].values():
        same("window.*", value, WINDOW_KEYS)
    for value in result["main"]["D"].values():
        same("D.*", value, "sum ci")
    for value in result["main"]["recovery"].values():
        same("recovery.*", value, "none recovered censored T_b T_f T_e lower_b first_loss_skipped")
    same("early", result["early"], "cached adaptive legit checks_runs gateway_log_lines overlap_agent_legit")
    for name in ("cached", "adaptive", "legit"):
        same("early." + name, result["early"][name], EARLY_KEYS)
    for value in result["pilot"].values():
        same("pilot.*", value, "rows ok_before_first_failure failures ok_after_first_failure re_resolves")


def count(series_dir):
    """Все числа, пояснения к ним и список того, что не сошлось."""
    global MAIN
    MAIN = str(series_dir)
    problems.clear()
    main_part, main_notes = count_main()
    early_part, early_notes = count_early()
    result = {"main": main_part, "early": early_part, "pilot": count_pilot()}
    check_keys(result)
    return result, main_notes, early_notes, list(problems)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--series-dir", required=True)
    parser.add_argument("--out", required=True)
    sys.stdout.reconfigure(encoding="utf-8")
    args = parser.parse_args()
    began = time.perf_counter()
    result, main_notes, early_notes, _ = count(args.series_dir)
    with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(result, handle, ensure_ascii=False, indent=1)
        handle.write("\n")
    print("время работы, с: %.2f" % (time.perf_counter() - began))
    print("не сошлось:", problems if problems else "ничего")
    for title, notes in (("основная серия", main_notes), ("ранняя серия", early_notes)):
        print("---", title)
        for name, value in notes.items():
            print("  %s: %s" % (name, value))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
