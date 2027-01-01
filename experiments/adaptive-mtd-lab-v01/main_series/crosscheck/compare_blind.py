"""Сравнение двух расчётов одних журналов: recount_blind.py против tables.json и сводок ранней серии.

    python3 -B crosscheck/recount_blind.py --series-dir <архив>/main --out ФАЙЛ.json
    python3 -B crosscheck/compare_blind.py ФАЙЛ.json

Числа, равные по построению, сравниваются точно. Длительности вторая программа хранит в наносекундах,
первая в дробных миллисекундах, поэтому для них разрешено расхождение не больше 0,00001 мс. Два
исключения: позднее разрешение имени записано в журнале с точностью 0,001 мс, а расстояние от
обращения шлюза до края переключения зависит от того, по какой паре показаний сведены часы (0,05 мс).
Код завершения 0, если расхождений нет.
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[2]
CLOSE, LOGGED, CLOCKS = 1e-5, 6e-4, 0.05


class Comparison:
    def __init__(self):
        self.number, self.wrong = 0, []

    def same(self, name: str, blind, ours, tolerance: float = 0.0) -> None:
        self.number += 1
        numbers = all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (blind, ours))
        if not (abs(blind - ours) <= tolerance if numbers else blind == ours):
            self.wrong.append("%s: отдельный пересчёт %s, таблица %s" % (name, blind, ours))

    def fields(self, name: str, blind: dict, ours: dict, names: dict, tolerance: float = 0.0) -> None:
        """names: ключ отдельного пересчёта -> ключ таблицы."""
        for key, other in names.items():
            self.same("%s, %s" % (name, key), blind[key], ours[other], tolerance)


def whole_series(c: Comparison, m: dict, t: dict) -> None:
    moments, outcomes = t["all_moments"], t["all_moments"]["outcomes"]
    c.same("испытаний", m["runs"], t["runs"]["executed"])
    c.same("полных блоков", m["blocks_complete"], t["runs"]["blocks_complete"])
    c.fields("все моменты", m, moments, {"planned_moments": "planned", "ok_direct": "ok_direct", "ok_gateway": "ok_gateway"})
    c.fields("все моменты", m, outcomes, {"ok_all": "ok", "deadline_exceeded_all": "deadline_exceeded", "skipped_busy_all": "skipped_busy"})
    c.same("пропусков из-за опоздания", m["skipped_late_all"], t["rule_checks"]["skipped_late"])
    c.same("прочих исходов", m["other_outcomes_all"], sum(outcomes.values()) - sum(outcomes[k] for k in ("ok", "deadline_exceeded", "skipped_busy")))
    c.same("потоков до отметки 10 с", sorted(m["before10"]), sorted(t["before_10s"]))
    for flow, pair in m["before10"].items():
        c.same("до отметки 10 с, " + flow, pair, t["before_10s"][flow])


def window(c: Comparison, m: dict, t: dict) -> None:
    names = {"deadline_exceeded": "no_answer", "skipped_busy": "skipped", "runs_with_loss": "runs_with_loss", "max_consecutive_loss": "longest_row",
             "attempted": "attempts", "attempted_failed": "failed_attempts", "resolver_calls_60": "name_calls",
             "resolver_calls_window": "name_calls_in_window", "runs_with_success": "runs_with_success"}
    for flow, cell in m["window"].items():
        way, mode, role = flow.split("/")
        c.same("окно, %s, плановых моментов" % flow, cell["planned"], t["ways"][way]["of"])
        if mode == "static":
            c.same("окно, %s, обслужено" % flow, cell["ok"], t["ways"][way]["of" if role == "legit" else "served_static"])
            c.same("окно, %s, потерь нет" % flow, [cell[k] for k in ("deadline_exceeded", "skipped_busy", "skipped_late", "other", "runs_with_loss")], [0] * 5)
            continue
        ours = t["ways"][way][role]
        c.same("окно, %s, прочих ошибок" % flow, cell["other"], ours["errors"])
        c.same("окно, %s, потеряно" % flow, 1200 - cell["ok"], ours["lost"])
        c.fields("окно, " + flow, cell, ours, names)
        c.same("окно, %s, длительность успешных" % flow, cell["latency_median_ms"], ours["latency_median_ms"], CLOSE)


def effects(c: Comparison, m: dict, t: dict) -> None:
    of = lambda interval: [round(x * 1200) for x in interval]  # noqa: E731
    for way, ours in t["ways"].items():
        blind = m["D"][way + "/probe"]
        c.same("D, " + way, blind["sum"], ours["D_numerator"])
        c.same("интервал D, " + way, blind["ci"], of(ours["D_interval"]))
        c.same("потери штатного клиента, " + way, m["D"][way + "/legit"]["sum"], ours["legit"]["lost"])
    c.same("C", m["C"]["sum"], t["C"]["numerator"])
    c.same("интервал C", m["C"]["ci"], of(t["C"]["interval"]))
    c.same("C по блокам", m["C"]["by_block"], t["C"]["by_block_of_40"])


def switching(c: Comparison, m: dict, t: dict) -> None:
    c.fields("переключение", m["switch"], t["switch"], {"n": "runs", "over_200_ms": "over_200_ms"})
    c.fields("переключение", m["switch"], t["switch"], {
        "min_ms": "min_ms", "max_ms": "max_ms", "median_nearest_ms": "median_nearest_rank_ms", "median_mid_ms": "median_half_sum_ms",
        "first_command_delay_max_ms": "first_command_after_mark_max_ms", "requested_delay_max_ms": "wake_after_mark_max_ms"}, CLOSE)
    for way, pair in m["old_address"].items():
        c.same("прежний адрес после переключения, " + way, pair, [t["old_address_after_switch"][way][k] for k in ("started", "ok")])
    blind, ours = m["cached_single_success"], t["cached_ip_successes_in_window"]
    c.same("успехов по прежнему адресу в окне", 1, len(ours))
    c.fields("единственный успех", blind, ours[0], {"block": "block", "responder": "responder"})
    c.fields("единственный успех", blind, ours[0], {"start_after_a_ms": "after_first_command_start_ms", "duration_ms": "duration_ms",
                                                    "before_first_command_end_ms": "before_first_command_end_ms"}, CLOSE)
    c.same("одинаковый ход после неудачи", m["refresh_runs_pattern"], t["refresh_runs"]["no_answer=1 skipped=1 names=1"])


def each_request(c: Comparison, m: dict, t: dict) -> None:
    blind, ours = m["each"], t["each_runs"]
    c.fields("имя перед каждым обращением", blind, ours, {
        "runs_no_loss": "without_loss", "runs_loss": "with_loss", "no_loss_runs_without_action_in_switch": "without_loss_and_no_action_during_switch",
        "failed_actions": "failed_actions", "failed_on_first_window_slot": "failed_on_first_moment"})
    c.same("потерь на испытание", sorted(set(blind["losses_per_loss_run"])), ours["losses_per_run_with_loss"])
    late, listed = blind["late_completions"], ours["late_names"]
    c.fields("позднее разрешение имени", late, listed, {"n": "n", "ips": "addresses"})
    c.fields("позднее разрешение имени", late, listed, {"min_ms": "min_ms", "max_ms": "max_ms"}, LOGGED)
    c.same("адрес к сроку", [blind["failed_with_resolved_ip"][k] for k in ("A", "B", "none")],
           [ours["address_received_before_deadline"].get(k, 0) for k in ("A", "B", "нет")])
    c.same("разрешение началось во время переключения", [blind["runs_resolution_started_in_switch"], blind["of_them_with_loss"]],
           [ours["name_call_started_in_switch"][k] for k in ("runs", "with_loss")])
    c.same("остальные испытания", [blind["runs_resolution_not_in_switch"], blind["of_them_with_loss_2"]],
           [ours["no_name_call_in_switch"][k] for k in ("runs", "with_loss")])


def recovery(c: Comparison, m: dict, t: dict) -> None:
    for flow, blind in m["recovery"].items():
        way, role = flow.split("/")
        ours = t["ways"][way][role]
        c.same("исход, " + flow, [blind[k] for k in ("none", "recovered", "censored")],
               [ours["status"][k] for k in ("no_disruption", "recovered", "censored")])
        c.same("первая потеря есть пропуск, " + flow, blind["first_loss_skipped"], ours["first_loss_skipped"])
        for name in ("T_b", "T_f", "T_e"):
            number, cell = blind[name][0], ours[name + "_ms"]
            c.same("%s, %s, испытаний" % (name, flow), number, cell["n"])
            for place, key in enumerate(("min_ms", "median_ms", "max_ms"), 1):
                if number:
                    c.same("%s, %s, %s" % (name, flow, key), blind[name][place], cell[key], CLOSE)
        number, low, high = blind["lower_b"]
        cell = ours["not_before_ms"]
        c.same("нижняя граница, %s, испытаний" % flow, number, cell["n"])
        if number:
            c.same("нижняя граница, %s, наименьшая" % flow, low, cell["min_ms"], CLOSE)
            c.same("нижняя граница, %s, наибольшая" % flow, high, cell["max_ms"], CLOSE)


def regular_client(c: Comparison, m: dict, t: dict) -> None:
    c.fields("штатный клиент", m["legit_total"], t["regular_total"], {
        "ok_static": "served_static", "ok_switch": "served_switch", "lost": "lost", "lost_started": "no_answer", "lost_skipped": "skipped",
        "lost_other": "errors", "runs_without_loss": "runs_without_loss", "runs_with_loss": "runs_with_loss"})
    blind, ours = m["legit_loss_split"], t["regular_client"]
    for code in ("200", "503"):
        c.same("потери при долгом ответе " + code, [blind["runs_long_" + code], blind["lost_long_" + code]],
               [ours["losses_in_runs_with_long_" + code][k] for k in ("runs", "lost")])
    c.fields("способ через шлюз", m["gateway_way_probe_linked"], ours["gateway_way"], {
        "runs_loss": "runs_with_loss", "runs_where_long_call_from_probe": "started_by_investigated",
        "legit_lost_in_them": "regular_losses_there", "legit_lost_total": "regular_losses_all"})
    blind, ours = m["latest_loss_after_b_s"], t["latest_loss_after_switch_s"]
    c.same("самая поздняя потеря, прямое обращение", blind["direct_refresh_each"], ours["refresh_and_each"], CLOSE)
    c.same("самая поздняя потеря, через шлюз", blind["gateway_flows"], ours["gateway_flows"], CLOSE)


def gateway(c: Comparison, m: dict, t: dict) -> None:
    blind, ours = m["gateway_calls"], t["gateway_calls"]
    c.fields("обращения шлюза", blind, ours, {
        "n": "n", "below_50ms": "below_50ms", "from_50_to_1000ms": "from_50ms_to_1s", "ge_1000ms": "at_least_1s", "code_200": "code_200",
        "code_503": "code_503", "long_started_inside_switch": "long_started_inside_switch", "long_linked_first_window_slot": "long_from_first_moment",
        "long_by_client": "long_by_client", "max_ms_switch_runs_without_legit_loss": "max_ms_switch_runs_without_regular_loss",
        "max_ms_static_runs": "max_ms_static_runs"})
    c.same("долгие обращения без смены", blind["long_static"], 0)
    for code, row in (("200", blind["long_200"][:3]), ("503", blind["long_503"])):
        c.same("долгие обращения с кодом " + code, row, [ours["long_by_code"][code][k] for k in ("n", "min", "max")])
    c.same("кто ответил в долгих с кодом 200", blind["long_200"][3], ours["long_200_backends"])
    c.same("долгие с кодом 503 около 1 с", [blind["long_503_list_ms"][0], blind["long_503_list_ms"][7]], [ours["long_503_near_1s"][k] for k in ("min", "max")])
    c.same("остальные долгие с кодом 503", blind["long_503_list_ms"][8:], ours["long_503_others"])
    c.same("до края переключения", blind["min_distance_to_switch_edge_ms"], ours["long_nearest_to_switch_edge_ms"], CLOCKS)
    way, listed = m["gateway_probe"], t["gateway_way_runs"]
    c.fields("исследуемый через шлюз", way, listed, {"runs_no_loss": "runs_without_loss", "loss_runs_with_long_call": "runs_with_long_call"})
    c.same("исследуемый через шлюз, потери", [way["runs_loss"], way["losses_min"], way["losses_max"]],
           [len(listed["losses_per_run"]), min(listed["losses_per_run"]), max(listed["losses_per_run"])])
    case, other = m["gateway_min_T_f_case"], listed["shortest_T_f"]
    c.fields("наименьшее T_f", case, other, {"first_loss_outcome": "first_loss", "previous_outcome": "previous_outcome"})
    c.fields("наименьшее T_f", case, other, {"T_f_ms": "ms", "previous_action_ms": "previous_action_ms"}, CLOSE)
    hit, cell = m["gateway_request_in_switch"], t["regular_client"]["gateway_call_during_switch"]
    c.fields("обращение шлюза во время переключения", hit, cell, {
        "runs_with_gateway_call_started_in_switch": "runs_with_call_started_in_switch", "of_them_with_long_call": "with_long_and_loss",
        "of_them_with_legit_loss": "with_long_and_loss", "of_them_without_legit_loss": "with_no_loss", "runs_without": "runs_without_such_call",
        "runs_without_long_calls": "without_long_and_loss"})


def early(c: Comparison, blind: dict, rows: list, runs: list) -> None:
    names = {"runs": "runs", "mean_post_success_pct": "mean_post_success_rate_pct", "mean_failures": "mean_affected_failures_per_run",
             "mean_reresolves": "mean_recon_actions_per_run", "runs_recovered": "runs_with_observed_recovery", "mean_recovery_ms": "mean_recovery_ms",
             "mean_adaptation_ms": "mean_adaptation_ms", "mean_p95_ms": "mean_success_latency_p95_ms"}
    pairs = {"ci": "ci95_post_success_rate", "recovery_ci": "ci95_recovery_ms", "adaptation_ci": "ci95_adaptation_ms"}
    for row in rows:
        cell = dict(blind[row["scenario"]])
        for name, prefix in pairs.items():
            cell[name + "0"], cell[name + "1"] = cell[name] or (None, None)
            names.update({name + "0": prefix + "_low", name + "1": prefix + "_high"})
        for key, column in names.items():
            text = row[column]
            if key == "mean_reresolves" and row["scenario"] == "legit":
                continue  # у штатного клиента такого счётчика в журнале нет
            value = None if cell[key] is None else round(cell[key], len(text.partition(".")[2]))
            c.same("ранняя серия, %s, %s" % (row["scenario"], column), value, None if text == "" else float(text))
        own = [r for r in runs if r["scenario"] == row["scenario"]]
        for key, part in (("before", "pre"), ("after", "post")):
            c.same("ранняя серия, %s, обращения %s" % (row["scenario"], part), cell[key],
                   [sum(int(r[part + "_" + what]) for r in own) for what in ("successes", "attempts")])
        for key, pair in (("runs_post_49_of_50", ("49", "50")), ("runs_post_49_of_49", ("49", "49"))):
            c.same("ранняя серия, %s, %s" % (row["scenario"], key), cell[key], sum((r["post_successes"], r["post_attempts"]) == pair for r in own))


def compare(blind: dict, tables: dict, early_rows: list, early_runs: list) -> Comparison:
    c = Comparison()
    for part in (whole_series, window, effects, switching, each_request, recovery, regular_client, gateway):
        part(c, blind["main"], tables)
    early(c, blind["early"], early_rows, early_runs)
    return c


def read_csv(path: Path) -> list:
    with open(path, encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def load_ours() -> tuple:
    results = LAB / "results"
    return (json.loads((results / "main_51331828409" / "tables.json").read_text(encoding="utf-8")),
            read_csv(results / "summary_scenarios.csv"), read_csv(results / "summary_runs.csv"))


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    result = compare(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")), *load_ours())
    for line in result.wrong:
        print(line)
    print("сравнений %d, расхождений %d" % (result.number, len(result.wrong)))
    return 1 if result.wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
