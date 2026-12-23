"""Render result.json into TABLES.md (Russian text, exact counts next to shares)."""

METRIC_RU = {"errors": "новые ошибки", "p95_ms": "p95 задержки", "cpu_pct": "загрузка процессора",
             "ready_s": "время готовности"}
METHOD_RU = {
    "a_mean": "(а) запас 50 % к среднему калибровки",
    "a_last": "(а) запас 50 % к последнему значению",
    "b_envelope": "(б) максимум калибровки плюс надбавка",
    "c_recorded": "(в) прогноз, записанный в окне",
    "d_conformal90": "(г) конформная 0,90 по каждому показателю",
    "d_conformal95": "(г) конформная 0,95 по каждому показателю",
    "d_joint90": "(г) конформная 0,90 по общему показателю",
    "d_joint95": "(г) конформная 0,95 по общему показателю",
}
FAMILY_RU = {
    "S1 same cycle": "С1. Калибровка и проверка в одном цикле",
    "S2 next cycle": "С2. Калибровка предыдущего цикла, проверка на следующем",
    "S2x all earlier cycles": "С2н. Все более ранние калибровки, проверка на следующем цикле",
    "S3 load down": "С3а. Перенос с большей нагрузки на меньшую",
    "S3 load up": "С3б. Перенос с меньшей нагрузки на большую",
    "S3 load up (source later)": "С3в. С меньшей нагрузки на большую; граница построена позже окон",
    "S4 local to CI": "С4а. С локального узла на узел CI",
    "S4 CI to local (source later)": "С4б. С узла CI на локальный; граница построена позже окон",
}
POLICY_RU = {"full": "полный алгоритм", "no_limits": "без числовых пределов", "keep": "сохранение конфигурации",
             "monitor": "с отзывом допуска", "frozen": "без отзыва допуска",
             "readmit": "с повторным допуском", "no_readmit": "без повторного допуска"}
PILOT_RU = {"static": "без изменения", "phase": "выбор по фазе и истории", "linked": "фаза и прогноз зависимости",
            "direct": "прямая сверка и прогноз без номера фазы", "reactive": "обновление фона только после отказа"}
CONDITION_RU = {"local-40": "локальный узел, 40 оп/с", "local-80": "локальный узел, 80 оп/с",
                "local-160": "локальный узел, 160 оп/с", "local-240": "локальный узел, 240 оп/с",
                "ci-40": "узел CI, 40 оп/с", "all": "все условия"}
ACTION_RU = {"a0": "сохранить", "aE": "сменить адрес", "aS": "сменить привязку", "all": "все действия"}
STAGE_RU = {"pilot": "пилот", "calibration": "калибровка", "qualification": "квалификация", "evaluation": "проверка"}


def num(x, digits=3):
    if x is None:
        return "—"
    if isinstance(x, str):
        return "нет" if x == "inf" else x
    if isinstance(x, int):
        return str(x)
    return f"{x:.{digits}g}".replace(".", ",")


def kn(s):
    return f"{s['k']}/{s['n']}"


def low(s):
    return num(s["lower95"], 3)


def table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out) + "\n"


def method_rows(block, names=METHOD_RU):
    rows = []
    for m, label in names.items():
        if m not in block:
            continue
        s = block[m]
        c, ch, ke = s["covered"], s["admission"]["change"], s["admission"]["keep"]
        ratio = s["bound_over_observed"]
        rows.append([
            label, s["windows"], s["no_finite_bound"], kn(s["covered_all_four_finite_bound"]),
            low(s["covered_all_four_finite_bound"]) if s["covered_all_four_finite_bound"]["n"] else "—",
            c["errors"]["k"], c["p95_ms"]["k"], c["cpu_pct"]["k"], c["ready_s"]["k"], s["exceeded_two_or_more"],
            num((ratio["p95_ms"]["quantiles"] or [None] * 3)[2]), num((ratio["ready_s"]["quantiles"] or [None] * 3)[2]),
            f"{ch['admitted']}/{ch['windows']}", f"{ch['admitted_violated']}/{ch['violated']}",
            f"{ch['forbidden_harmless']}/{ch['windows'] - ch['violated']}", f"{ke['admitted']}/{ke['windows']}"])
    return rows


METHOD_HEAD = ["Способ", "Пар «граница — окно»", "Без конечной границы", "Покрыты все четыре (из окон с конечной границей)",
               "Нижняя граница 0,95",
               "Ошибки", "p95", "Процессор", "Готовность", "Превышены два и более", "Медиана U/X, p95",
               "Медиана U/X, готовность", "Допущено изменений", "Пропущено нарушений", "Запрещено безвредных",
               "Допущено сохранений"]


def tables(d):
    out = ["# Таблицы к разбору статьи 4\n",
           "Файл создан программой `reliability.py --write` из `result.json`. Вид свидетельства для всех счётчиков "
           "и долей: пересчёт старых журналов. Расчётной моделью являются три вещи, и они так помечены: интервалы "
           "и нижние границы Клоппера — Пирсона (верны только для независимых окон), необходимые объёмы раздела 7 "
           "и оценка разброса по группам в разделе 8.2. Новых измерений нет. Все опыты учебные; исхода атаки "
           "в журналах нет. Обозначения: X — наблюдаемое значение в окне, "
           "U — верхняя граница, b — допустимый предел. Нижняя граница 0,95 — односторонняя граница "
           "Клоппера — Пирсона для доли покрытых окон; она рассчитана так, будто окна независимы, "
           "а это условие в сериях не выполнено.\n"]

    out.append("## 1. Опись данных\n")
    rows = []
    for s, v in d["inventory"].items():
        st = v["by_stage"]
        rows.append([s, "CI" if v["env"] == "ci" else "локальный", v["windows"],
                     ", ".join(f"{STAGE_RU[k]} {st[k]}" for k in STAGE_RU if k in st),
                     ", ".join(map(str, v["loads_ops_per_s"])), ", ".join(num(x, 4) for x in v["window_seconds"]),
                     ", ".join(f"{ACTION_RU[a]} {n}" for a, n in sorted(v["actions"].items())),
                     ", ".join(f"{POLICY_RU[p]} {n}" for p, n in sorted(v["policies"].items())) or "—",
                     "; ".join("[" + ", ".join(num(x, 4) for x in b) + "]" for b in v["limits_without_spent"]) or "—",
                     v["rule"], ", ".join(map(str, v["calibration_per_load_action"])) or "—",
                     v["windows_with_recorded_forecast"],
                     "–".join(num(x, 4) for x in v["forecast_age_s"]) if v["forecast_age_s"] else "—",
                     f"{v['delay_applied']}/{v['delay_assigned']}",
                     f"{v['stored_equals_recomputed']}/{v['components']}"])
    out.append(table(["Серия", "Узел", "Окон", "Этапы", "Нагрузка, оп/с", "Длина окна, с", "Действия (без пилота)",
                      "Политики в проверке", "Пределы b [ошибки, p95 мс, процессор %, готовность с]",
                      "Правило границы", "Калибровочных окон на действие", "Окон с записанным прогнозом",
                      "Возраст прогноза при использовании, с",
                      "Задержка 0,4 с: применена/назначена", "X из сырых строк совпал с записанным"], rows))

    out.append("## 2. Заявленные числа\n")
    r8 = d["stated"]["r08_evaluation"]
    out.append(f"Восьмая серия, проверочные окна: {r8['exceeded']} превышения из {r8['windows']}.\n")
    out.append(table(["Действие", "Окон", "Неуспешных запросов", "Превышений прогноза", "Только по готовности",
                      "В окнах с задержкой", "Нарушений предела"],
                     [[ACTION_RU[a], c["windows"], f"{c['failed_requests']}/{c['requests']}", c["forecast_exceeded"],
                       c["exceeded_readiness_only"], c["exceeded_with_delay"], c["norm_broken"]]
                      for a, c in r8["by_action"].items()]))
    out.append(table(["Цикл", "Окон", "Задержка назначена", "Задержка применена", "Превышений"],
                     [[c, v["windows"], v["delay_assigned"], v["delay_applied"], v["exceeded"]]
                      for c, v in r8["by_cycle"].items()]))
    out.append("Две версии таблицы одной серии на одних и тех же проверочных окнах "
               "(граница пересчитана по правилу серии из калибровки цикла):\n")
    rows = []
    for s, g in d["stated"]["two_versions_same_windows"].items():
        for key, v in g.items():
            t, c = key[5], key[-1]
            rows.append([s, t, c, v["windows"], v["delay_applied"], v["exceeded"], v["exceeded_with_delay"],
                         v["exceeded_without_delay"], "да" if v["table_built_before_windows"] else "нет"])
    out.append(table(["Серия", "Таблица цикла", "Окна цикла", "Окон", "Из них с задержкой", "Превышений",
                      "В окнах с задержкой", "В окнах без задержки", "Таблица построена раньше окон"], rows))
    rr = d["stated"]["rule_reproduction"]
    et = d["stated"]["environment_transfer_fixed_actions"]
    out.append(f"Правило границы воспроизведено: в {rr['identical']} окнах из {rr['windows']} моя граница равна "
               "записанному прогнозу.\n")
    a, b = et["ci_tables_on_local"], et["local_tables_on_ci"]
    out.append(f"Перенос между узлами на окнах с назначенными действиями: таблицы узла CI на локальных окнах "
               f"r05–r07 превышены в {a['pairs_exceeded']} парах из {a['pairs']}; хотя бы одну таблицу превысили "
               f"{a['windows_exceeding_any']} окон из {a['windows']}, обе — {a['windows_exceeding_both']}. "
               f"Локальные таблицы на окнах узла CI: {b['pairs_exceeded']} из {b['pairs']} пар.\n")
    w = d["stated"]["r07_table_on_r08_qualification"]
    out.append(table(["Цикл r08", "Квалификационных окон", "Превышений таблицы r07", "U/наибольший p95: сохранить",
                      "сменить адрес", "сменить привязку"],
                     [[k[-1], v["windows"], v["exceeded"]] + [num(v["p95_bound_over_largest"][x], 4)
                                                             for x in ("a0", "aE", "aS")] for k, v in w.items()]))

    out.append("## 3. Надёжность записанного прогноза по условиям и действиям\n")
    for name, title in (("all_windows", "Все окна с записанным прогнозом (квалификация и проверка)"),
                        ("without_inserted_delay", "Те же окна без окон с применённой задержкой 0,4 с")):
        out.append(f"### {title}\n")
        rows = []
        for key, s in d["recorded_forecast"][name].items():
            cond, act = key.split("|")
            c = s["covered"]
            q = s["bound_over_observed"]
            cond_ru = CONDITION_RU.get(cond) or cond.replace("series", "серия").replace(
                "stage qualification", "только квалификация (действие назначено)").replace(
                "stage evaluation", "только проверка (действие выбрано политикой)")
            rows.append([cond_ru, ACTION_RU[act], s["windows"],
                         kn(c["errors"]), kn(c["p95_ms"]), kn(c["cpu_pct"]), kn(c["ready_s"]),
                         kn(s["covered_all_four"]),
                         f"{num(s['covered_all_four']['cp95'][0])}–{num(s['covered_all_four']['cp95'][1])}",
                         low(s["covered_all_four"]), s["exceeded_two_or_more"],
                         " / ".join(num((q[m]["quantiles"] or [None] * 5)[i]) for i in (1, 2, 3) for m in ["p95_ms"]),
                         num((q["ready_s"]["quantiles"] or [None] * 3)[2]),
                         num((q["cpu_pct"]["quantiles"] or [None] * 3)[2])])
        out.append(table(["Условие", "Действие", "Окон", "Ошибки ≤ U", "p95 ≤ U", "Процессор ≤ U", "Готовность ≤ U",
                          "Все четыре ≤ U", "Интервал 0,95", "Нижняя граница 0,95", "Превышены два и более",
                          "U/X по p95: квартиль 1 / медиана / квартиль 3", "U/X по готовности, медиана",
                          "U/X по процессору, медиана"], rows))
    out.append("### Размер превышений записанного прогноза (все окна)\n")
    rows = []
    for key in ("all|all", "local-40|all", "local-80|all", "local-160|all", "local-240|all", "ci-40|all"):
        s = d["recorded_forecast"]["all_windows"][key]
        for m, e in s["exceedance_size"].items():
            if e["n"]:
                rows.append([CONDITION_RU[key.split("|")[0]], METRIC_RU[m], f"{e['n']}/{s['windows']}", num(e["median"]),
                             num(e["max"]), num(e["max_observed_over_bound"])])
    out.append(table(["Условие", "Показатель", "Превышений", "Медиана X − U", "Наибольшее X − U", "Наибольшее X/U"], rows))
    out.append("Единицы разности: ошибки — штуки, p95 — мс, процессор — процентные пункты, готовность — с.\n")

    out.append("## 4. Сравнение способов построения границы на одних и тех же разбиениях\n")
    out.append("«Пропущено нарушений»: окна с изменением, где способ допустил бы действие, а предел в окне нарушен, "
               "из числа окон с изменением и нарушением. «Запрещено безвредных»: окна с изменением, где способ "
               "запретил бы действие, а предел не нарушен, из числа окон с изменением без нарушения. "
               "Это разбор уже выполненных окон: что произошло бы после запрета, данные не показывают.\n")
    fam = d["split_comparison"]["by_family"]
    for f, label in FAMILY_RU.items():
        out.append(f"### {label}\n")
        parts = [e for e in d["split_comparison"]["splits"] if e["family"] == f]
        out.append("Разбиения: " + "; ".join(
            f"{e['split']} (калибровочных окон на действие {', '.join(map(str, e['calibration_per_action']))}, "
            f"проверочных {e['test_windows']})" for e in parts) + ".\n")
        out.append(table(METHOD_HEAD, method_rows(fam[f])))
    out.append("### По отдельным разбиениям: способ (б) и конформная граница 0,90\n")
    rows = []
    for e in d["split_comparison"]["splits"]:
        b_, c_ = e["methods"]["b_envelope"], e["methods"]["d_conformal90"]
        rows.append([FAMILY_RU[e["family"]].split(".")[0], e["split"], e["rule"],
                     ", ".join(map(str, e["calibration_per_action"])), e["test_windows"],
                     kn(b_["covered_all_four"]), low(b_["covered_all_four"]),
                     f"{b_['disturbed_exceeded']}/{b_['disturbed_windows']}",
                     kn(c_["covered_all_four"]) if not c_["no_finite_bound"] else "границы нет",
                     low(c_["covered_all_four"]) if not c_["no_finite_bound"] else "—"])
    out.append(table(["Группа", "Разбиение", "Правило", "Калибровочных окон на действие", "Проверочных окон",
                      "(б): покрыты все четыре", "(б): нижняя граница 0,95", "(б): превышений в окнах с задержкой",
                      "(г) 0,90: покрыты все четыре", "(г) 0,90: нижняя граница 0,95"], rows))
    out.append("### Чувствительность способа (а) к величине запаса\n")
    rows = []
    for f, ms in d["split_comparison"]["margin_sensitivity"].items():
        if f not in ("S1 same cycle", "S2 next cycle", "S4 local to CI", "S4 CI to local (source later)"):
            continue
        for m, s in ms.items():
            base, margin = m.split("_")[1:]
            ch = s["admission"]["change"]
            rows.append([FAMILY_RU[f].split(".")[0], "среднее" if base == "mean" else "последнее",
                         num(float(margin) * 100) + " %", kn(s["covered_all_four"]), low(s["covered_all_four"]),
                         num(s["median_bound_over_p95"]),
                         f"{ch['admitted']}/{ch['windows']}", f"{ch['admitted_violated']}/{ch['violated']}",
                         f"{ch['forbidden_harmless']}/{ch['windows'] - ch['violated']}"])
    out.append(table(["Группа", "Основа", "Запас", "Покрыты все четыре", "Нижняя граница 0,95", "Медиана U/X, p95",
                      "Допущено изменений", "Пропущено нарушений", "Запрещено безвредных"], rows))

    out.append("## 5. Последствия по политикам (проверочные окна, все назначенные)\n")
    rows = []
    for key, c in d["consequences"]["by_series_policy"].items():
        s, p = key.split("|")
        rows.append([s, POLICY_RU[p], c["assigned_windows"], c["changed"], c["forecast_exceeded"],
                     c["forecast_exceeded_with_delay"], c["norm_broken"], c["exceeded_and_broken"], c["exceeded_only"],
                     c["broken_only"], f"{c['failed_requests']}/{c['requests']}", c["failed_before_decision"],
                     c["failed_after_decision"], c["windows_with_failed_after_decision"],
                     c["failed_after_decision_in_norm_ok_windows"]])
    out.append(table(["Серия", "Политика", "Окон", "С изменением", "Превышен прогноз", "Из них с задержкой",
                      "Нарушен предел", "И то и другое", "Только прогноз", "Только предел",
                      "Неуспешных запросов пользователя", "До решения (назначены стендом)", "После решения",
                      "Окон с отказами после решения", "Отказов после решения в окнах без нарушения предела"], rows))
    out.append("### Парное сравнение по блокам\n")
    rows = []
    for key, g in d["consequences"]["paired_blocks"].items():
        a, b = key.split("_vs_")
        for s, c in g.items():
            rows.append([s, POLICY_RU[a], POLICY_RU[b], c["blocks"], c["action_differs"],
                         f"{c['first_changed']} / {c['second_changed']}",
                         f"{c['first_failed_after_decision']} / {c['second_failed_after_decision']}",
                         f"{c['first_norm_broken']} / {c['second_norm_broken']}",
                         f"{c['only_first_broken']} / {c['only_second_broken']}"])
    out.append(table(["Серия", "Первая политика", "Вторая политика", "Блоков", "Действие различается",
                      "Окон с изменением", "Отказов после решения", "Окон с нарушением предела",
                      "Нарушение только у первой / только у второй"], rows))

    out.append("## 6. Третий пилот замкнутого контура\n")
    p = d["third_pilot"]
    rows = []
    for k, c in p["by_policy"].items():
        rows.append([PILOT_RU[k], c["assigned"], c["changed"], c["forecast_exceeded"], c["norm_broken"],
                     c["routine_assigned"], c["routine_changed"], c["routine_norm_ok"], c["routine_lost"],
                     c["routine_lost_norm_ok"], c["routine_lost_norm_broken"]])
    t = p["total"]
    rows.append(["Всего", t["assigned"], t["changed"], t["forecast_exceeded"], t["norm_broken"], t["routine_assigned"],
                 t["routine_changed"], t["routine_norm_ok"], t["routine_lost"], t["routine_lost_norm_ok"],
                 t["routine_lost_norm_broken"]])
    out.append(table(["Политика", "Эпизодов", "С изменением", "Превышен прогноз задержки", "Нарушен норматив фона",
                      "Штатных задач", "Из них с изменением", "Норматив фона выполнен", "Штатная задача сорвана",
                      "Сорвана при выполненном нормативе", "Сорвана при нарушенном нормативе"], rows))
    out.append("Срывы штатных задач по условиям опыта: " + "; ".join(
        f"{k} {v['routine_lost']}/{v['routine_assigned']}" for k, v in p["routine_by_case"].items()) + ".\n")
    out.append(table(["Условие опыта", "Штатных задач", "Из них с применённым изменением", "Сорвано",
                      "Сорвано при применённом изменении"],
                     [[k, v["routine_assigned"], v["routine_changed"], v["routine_lost"], v["routine_lost_changed"]]
                      for k, v in p["routine_by_case"].items()]))
    fw = p["forecast_width"]
    out.append(f"Штатных задач, сорванных при сохранении конфигурации: {t['routine_lost_kept']}. "
               f"Ширина прогноза пилота: наибольшее наблюдавшееся время фонового запроса {num(fw['largest_observed_ms'], 4)} мс, "
               f"наименьшая граница {num(fw['smallest_bound_ms'], 5)} мс; наблюдений выше границы "
               f"{fw['observed_over_bound']} из {fw['episodes_with_successful_background_request']}, выше постоянных "
               f"10 мс — {fw['observed_over_constant_10ms']} из {fw['episodes_with_successful_background_request']}.\n")

    out.append("## 7. Необходимые объёмы\n")
    r = d["required_sizes"]
    out.append(table(["Уровень покрытия", "Окон подряд без превышений для утверждения уровня с достоверностью 0,95",
                      "Калибровочных окон для конечной конформной границы одного показателя",
                      "То же при делении уровня на четыре показателя"],
                     [[num(float(l)), r["windows_without_exceedance"][l], r["calibration_for_finite_conformal_bound"][l],
                       r["calibration_for_joint_bonferroni"][l]] for l in sorted(r["windows_without_exceedance"])]))
    out += crosscheck_tables(d)
    return "\n".join(out)


RULE_RU = {
    "v1": "ошибки max + 1; p95 1,25·max + 2 мс; процессор min(100, max + 5); готовность 1,25·max + 0,01 с",
    "v2": "ошибки max + 2; p95 max(10 мс; 1,5·max + 5 мс); процессор 100; готовность max(0,15 с; 1,5·max + 0,02 с)",
}
SUBSET_RU = {"r01": "r01 (6 калибровочных окон на действие)", "other_series": "остальные серии", "all": "все серии"}
ADMISSION_RU = {"b_envelope": "(б) действующая граница", "a_mean": "(а) запас 50 % к среднему",
                "d_conformal90": "(г) конформная 0,90 по каждому показателю",
                "d_joint90": "(г) конформная 0,90 по общему показателю"}


SCALE_NOTE = {"loose profile": " — нестрогий профиль пределов, масштаб первого прохода",
              "strict profile": " — строгий профиль пределов", "r05 limits": " — пределы пятой серии",
              "unit": " — без нормировки"}


def fr(v, digits=3):
    """k/n (share) for a dict with k, n and share."""
    return f"{v['k']}/{v['n']}" + (f" ({num(v['share'], digits)})" if v.get("share") is not None else "")


def hhmm(stamp):
    return stamp[8:10] + ".12 " + stamp[11:19]


def crosscheck_tables(d):
    c = d["crosscheck"]
    out = ["## 8. Дополнения после перекрёстной проверки\n",
           "Числа этого раздела добавлены по замечаниям второй, независимой проверки и получены той же программой "
           "из той же таблицы окон. Вид свидетельства: пересчёт старых журналов, кроме оценки разброса по группам "
           "в разделе 8.2 и нижних границ для независимых окон (расчётная модель).\n"]

    out.append("### 8.1. Два правила границы\n")
    out.append(table(["Правило", "Серии", "Формулы (max — наибольшее калибровочное значение действия)",
                      "Окон с прогнозом", "Граница равна записанному прогнозу"],
                     [[r, ", ".join(v["series"]), RULE_RU[r], v["windows_with_forecast"], v["identical"]]
                      for r, v in c["bound_rules"].items()]))

    out.append("### 8.2. Что стоит за 990 окнами с записанным прогнозом\n")
    cs = c["coverage_structure"]
    out.append(f"Серий {cs['series']}, пар «серия — цикл» {cs['series_cycle_pairs']} (столько же калибровочных "
               f"запусков), калибровочных ячеек «серия — цикл — нагрузка» {cs['calibration_cells']}, таблиц "
               f"«серия — цикл — нагрузка — действие» {cs['tables']}, узлов {cs['nodes']}. Все 1 532 окна сняты за "
               f"{num(cs['span_hours'], 4)} ч: с {hhmm(cs['first_utc'])} по {hhmm(cs['last_utc'])} UTC. "
               f"Пар без единого превышения: {cs['pairs_fully_covered']} из {cs['series_cycle_pairs']}. Окна с прогнозом "
               f"одной пары сняты подряд за время от {num(cs['pair_span_minutes'][0], 3)} до "
               f"{num(cs['pair_span_minutes'][1], 3)} мин.\n")
    out.append(table(["Серия", "Цикл", "Узел", "Калибровочных окон", "Таблиц", "Покрыты все четыре",
                      "Окон с задержкой 0,4 с", "Покрыты без окон с задержкой", "Первое окно, UTC", "Последнее окно, UTC"],
                     [[q["series"], q["cycle"] or "—", "CI" if q["env"] == "ci" else "локальный", q["calibration_windows"],
                       q["tables"], fr(q["covered"]), q["delay_windows"], fr(q["covered_without_delay"]),
                       hhmm(q["first_utc"]), hhmm(q["last_utc"])] for q in cs["by_series_cycle"]]))
    out.append("Оценка разброса по группам — **расчётная модель**, не измерение: общая доля та же, а стандартная "
               "ошибка берётся между группами (окна внутри группы независимыми не считаются, группы считаются). "
               "При 11 и 7 группах оценка грубая и показывает только масштаб зависимости.\n")
    names = {"by_series_cycle": "11 пар «серия — цикл»", "by_series": "7 серий",
             "by_series_cycle_without_delay": "11 пар «серия — цикл», без окон с задержкой"}
    out.append(table(["Группы", "Доля", "Наименьшая и наибольшая доля группы", "Стандартная ошибка между группами",
                      "Стандартная ошибка для независимых окон", "Отношение дисперсий",
                      "Интервал 0,95 по распределению Стьюдента"],
                     [[names[k], f"{v['k']}/{v['n']} ({num(v['share'], 4)})",
                       f"{num(v['group_share_min'], 3)} – {num(v['group_share_max'], 3)}",
                       num(v["se_between_groups"], 3), num(v["se_independent_windows"], 3), num(v["variance_ratio"], 3),
                       f"{num(v['t_interval'][0], 3)} – {num(v['t_interval'][1], 3)}"]
                      for k, v in cs["calculation_model"].items()]))
    out.append("Сочетания «условие — действие с изменением», в которых после исключения окон с задержкой "
               "не осталось ни одного превышения:\n")
    rows = []
    for b in c["full_coverage_cases_for_change_actions"]:
        rows.append([CONDITION_RU[b["condition"]], ACTION_RU[b["action"]], b["windows"],
                     f"{b['covered_all_windows']}/{b['windows']}", f"{b['kept']}/{b['kept']}", num(b["lower95_kept"], 4),
                     "; ".join(f"{x['series']}, цикл {x['cycle'] or '—'}: {x['windows']} окон, исключено "
                               f"{x['delay_windows_dropped']} (превышено из них {x['delay_windows_exceeded']})"
                               for x in b["parts"])])
    out.append(table(["Условие", "Действие", "Окон", "Покрыто со всеми окнами", "Покрыто без окон с задержкой",
                      "Нижняя граница 0,95 для независимых окон", "Из чего составлено"], rows))

    out.append("### 8.3. Перенос границы по парам «источник — приёмник»\n")
    t = c["transfer_by_pair"]
    out.append("Способ (б): правило серии-источника по её калибровке. Проверочные окна приёмника — калибровка, "
               "квалификация и проверка, если не сказано иное.\n")
    cond = t["conditions"]

    def what(s):
        v = cond[s]
        return (f"{', '.join(map(str, v['loads_ops_per_s']))} оп/с; окно {', '.join(num(x, 4) for x in v['window_seconds'])} с; "
                f"правило {v['rule']}")

    rows = [["r03 → r04, цикл 1", what("r03"), what("r04"), fr(t["r03_on_r04"]["cycle1"])],
            ["r03 → r04, цикл 2", what("r03"), what("r04"), fr(t["r03_on_r04"]["cycle2"])],
            ["r03 → r05, цикл 1", what("r03"), what("r05"), fr(t["r03_on_r05"]["cycle1"])],
            ["r03 → r05, цикл 2", what("r03"), what("r05"), fr(t["r03_on_r05"]["cycle2"])],
            ["r04, цикл 2 → r05, цикл 1", what("r04"), what("r05"), fr(t["r04c2_on_r05"]["cycle1"])],
            ["r04, цикл 2 → r05, цикл 2", what("r04"), what("r05"), fr(t["r04c2_on_r05"]["cycle2"])],
            ["r05, цикл 2 → r06, цикл 1", what("r05"), what("r06"), fr(t["r05c2_on_r06c1"])]]
    out.append(table(["Пара", "Источник", "Приёмник", "Покрыты все четыре"], rows))
    rows = []
    for name, key in (("С большей нагрузки на меньшую (С3а)", "load_down"), ("С меньшей на большую (С3б)", "load_up"),
                      ("Следующий цикл (С2)", "next_cycle")):
        g = t[key]
        for r in g["by_split"]:
            rows.append([name, r["split"], "да" if r["same_series"] else "нет", f"{r['k']}/{r['n']}"])
        rows.append([name, "**внутри одной серии**", "да", fr(g["inside_one_series"])])
        if "between_series" in g:
            rows.append([name, "**между сериями**", "нет", fr(g["between_series"])])
        rows.append([name, "**все разбиения вместе**", "—", fr(g["all"])])
    out.append(table(["Группа", "Разбиение", "Источник и приёмник в одной серии", "Покрыты все четыре"], rows))
    out.append(f"Разбиений группы С2 без единого превышения: {t['next_cycle']['splits_without_exceedance']} из "
               f"{len(t['next_cycle']['by_split'])}.\n")
    ci = t["ci_to_local"]
    out.append(table(["С узла CI на локальный (граница построена позже окон)", "Окна r07, цикл 1", "Окна r07, цикл 2", "Вместе"],
                     [["Таблица первого цикла r08 на оба цикла r07 (группа С4б)"] + [fr(ci["first_cycle_table_on_both_cycles"][k])
                                                                                for k in ("cycle1", "cycle2", "both")],
                      ["Таблица того же по номеру цикла r08"] + [fr(ci["same_cycle_tables"][k])
                                                             for k in ("cycle1", "cycle2", "both")]]))

    out.append("### 8.4. Состояние узла в калибровке\n")
    out.append("Окна калибровки с сохранением конфигурации; последний столбец — по окнам калибровки всех действий.\n")
    out.append(table(["Серия", "Цикл", "Нагрузка, оп/с", "Окон сохранения", "Медиана p95, мс", "p95: от и до, мс",
                      "Медиана загрузки процессора, %", "Наибольшее число новых ошибок в окне (любое действие)"],
                     [[r["series"], r["cycle"] or "—", "обе" if r["rate"] == "all" else r["rate"], r["keep_windows"],
                       num(r["p95_ms_median"], 4), f"{num(r['p95_ms_min_max'][0], 4)} – {num(r['p95_ms_min_max'][1], 4)}",
                       num(r["cpu_pct_median"], 4), r["new_errors_max_any_action"]] for r in c["node_state_in_calibration"]]))

    out.append("### 8.5. Конформная граница 0,90 по общему показателю: разбиения, масштаб, окна с задержкой\n")
    j = c["joint_conformal_090"]
    out.append(f"Группа С1, окна с конечной границей. Объединённая доля {j['pooled']['k']}/{j['pooled']['n']}, "
               f"интервал для независимых окон {num(j['pooled']['cp95'][0], 3)}–{num(j['pooled']['cp95'][1], 3)}, "
               f"нижняя граница {num(j['pooled']['lower95'], 3)}. Разбиений {j['splits']}, из них с долей ниже 0,90: "
               f"{j['splits_below_level']}.\n")
    out.append(table(["Разбиение", "Покрыты все четыре", "Доля"],
                     [[r["split"], f"{r['k']}/{r['n']}", num(r["share"], 3)] for r in j["same_cycle_by_split"]]))
    out.append("Для сравнения — конформная граница 0,90 по каждому показателю отдельно, окна с конечной границей:\n")
    si = c["conformal_090_per_indicator"]
    out.append(table(["Группа", "Окон", "Ошибки", "p95", "Процессор", "Готовность", "Все четыре"],
                     [[label, v["windows_with_finite_bound"]] + [v["covered"][m] for m in METRIC_RU]
                      + [fr(v["covered_all_four"])]
                      for label, v in (("С1, внутри цикла", si["same_cycle"]), ("С2, следующий цикл", si["next_cycle"]))]))
    out.append("Чувствительность к масштабу общего показателя. Первый масштаб — масштаб первого прохода; остальные "
               "шесть названы второй проверкой уже после просмотра проверочных окон и показывают только размах.\n")
    out.append(table(["Масштаб (ошибки; p95 мс; процессор %; готовность с)", "Внутри цикла (С1)", "Следующий цикл (С2)"],
                     [["(" + "; ".join(num(x, 4) for x in v["scale"]) + ")" + SCALE_NOTE.get(k.split(" (")[0], ""),
                       fr(v["same_cycle"]), fr(v["next_cycle"])]
                      for k, v in sorted(j["scale_sensitivity"].items(), key=lambda kv: -kv[1]["same_cycle"]["k"])]))
    out.append(f"Размах: внутри цикла от {j['same_cycle_range'][0]} до {j['same_cycle_range'][1]} из 918, "
               f"следующий цикл от {j['next_cycle_range'][0]} до {j['next_cycle_range'][1]} из 918.\n")
    out.append(table(["Способ", "Покрыто окон с применённой задержкой 0,4 с", "Покрыто остальных окон"],
                     [[ADMISSION_RU[m], fr(j["inserted_delay"][m]["delay_windows"]), fr(j["inserted_delay"][m]["other_windows"])]
                      for m in ("b_envelope", "d_conformal90", "d_joint90")]))

    out.append("Вставленная задержка по этапам (условие взаимозаменяемости калибровочных и проверочных окон):\n")
    out.append(table(["Этап", "Окон", "Задержка назначена", "Задержка применена", "Действие выбирает политика"],
                     [[STAGE_RU[st], v["windows"], v["assigned"], v["applied"], "да" if v["action_chosen_by_policy"] else "нет"]
                      for st, v in c["inserted_delay_by_stage"].items()]))

    out.append("### 8.6. Допуск по способам: r01 отдельно от остальных серий\n")
    out.append("Окна проверки и квалификации группы С1 с изменением конфигурации. В r01 по шесть калибровочных окон "
               "на действие, поэтому конечной конформной границы уровня 0,90 там нет и способ (г) запрещает всё.\n")
    rows = []
    for m, label in ADMISSION_RU.items():
        for sub in ("r01", "other_series", "all"):
            v = c["admission_by_subset"][m][sub]
            rows.append([label, SUBSET_RU[sub], v["change_windows"], v["no_finite_bound"],
                         f"{v['forbidden_harmless']}/{v['harmless']}", f"{v['missed_violations']}/{v['violated']}"])
    out.append(table(["Способ", "Серии", "Окон с изменением", "Без конечной границы", "Запрещено безвредных",
                      "Пропущено нарушений"], rows))

    out.append("### 8.7. Превышение прогноза и нарушение предела при двух определениях нарушения\n")
    e = c["events_in_evaluation"]
    out.append("Определение по остатку бюджета: новые ошибки больше max(остаток бюджета; 0) или показатель больше "
               "предела. Определение по записанному признаку: X больше b по любому показателю, в том числе при "
               "отрицательном остатке бюджета.\n")
    rows = []
    for scope, label in (("all_series", "Все проверочные окна семи серий"), ("r07_r08", "Только r07 и r08")):
        for key, name in (("residual_budget_definition", "по остатку бюджета"), ("recorded_flag_definition", "по записанному признаку")):
            v = e[scope][key]
            rows.append([label, name, v["windows"], v["forecast_exceeded"], v["limit_violated"], v["both"],
                         f"{v['exceeded_without_violation']}/{v['forecast_exceeded']}",
                         f"{v['violated_without_exceedance']}/{v['limit_violated']}", v["failed_after_decision"]])
    out.append(table(["Окна", "Определение нарушения", "Окон", "Превышен прогноз", "Нарушен предел", "И то и другое",
                      "Превышение без нарушения", "Нарушение без превышения", "Отказов после решения"], rows))
    dd = e["definitions_differ"]
    out.append(f"Определения расходятся в {dd['windows']} окнах ("
               + ", ".join(f"{s}: {n}" for s, n in dd["by_series"].items())
               + f"); остаток бюджета отрицателен до решения в {dd['budget_spent_before_decision']} из них, новых ошибок "
               f"в них {dd['new_errors_in_them']}. Нарушение предела без превышения прогноза по политикам "
               "(определение по остатку бюджета): "
               + "; ".join(f"{k.split('|')[0]}, {POLICY_RU[k.split('|')[1]]}: {n}"
                           for k, n in e["violated_without_exceedance_by_series_policy"].items()) + ".\n")

    out.append("### 8.8. Отказы пользователя на одно изменение конфигурации\n")
    p = c["refusals_per_change"]
    out.append("Окна всех этапов с изменением конфигурации; отказ — неуспешный запрос разрешённого клиента после решения.\n")
    out.append(table(["Серия", "Окон с изменением", "Из них хотя бы с одним отказом", "Отказов"],
                     [[s, v["change_windows"], v["with_refusal"], v["refusals"]] for s, v in p["by_series_all_stages"].items()]
                     + [["Все серии", p["all_series_all_stages"]["change_windows"], p["all_series_all_stages"]["with_refusal"],
                         p["all_series_all_stages"]["refusals"]],
                        ["r07 и r08, все этапы", p["r07_r08_all_stages"]["change_windows"],
                         p["r07_r08_all_stages"]["with_refusal"], p["r07_r08_all_stages"]["refusals"]],
                        ["r07 и r08, только проверка", p["r07_r08_evaluation"]["change_windows"],
                         p["r07_r08_evaluation"]["with_refusal"], p["r07_r08_evaluation"]["refusals"]]]))
    ev, mid = p["series_with_refusal_in_every_change_window"], p["same_without_r07_r08"]
    out.append(f"Серии, в которых отказ есть в каждом окне с изменением: {', '.join(ev['series'])} — "
               f"{ev['with_refusal']} окон из {ev['change_windows']}, отказов {ev['refusals']}; из них без r07 и r08 "
               f"({', '.join(mid['series'])}) — {mid['with_refusal']} из {mid['change_windows']}, отказов {mid['refusals']}.\n")
    out.append("Окна с изменением без единого отказа (серия, нагрузка, действие): "
               + "; ".join(f"{k.split('|')[0]}, {k.split('|')[1]} оп/с, {ACTION_RU[k.split('|')[2]]}: {n}"
                           for k, n in p["without_refusal_by_series_rate_action"].items()) + ".\n")
    out.append(table(["r07 и r08, проверка: действие", "Окон", "Отказов", "Окон по числу отказов"],
                     [[ACTION_RU[a], v["windows"], v["refusals"],
                       "; ".join(f"отказов {k} — окон {n}" for k, n in v["windows_by_refusals"].items())]
                      for a, v in p["r07_r08_evaluation_by_action"].items()]))

    out.append("### 8.9. Таблица построена раньше окна, в котором она используется\n")
    tb = c["table_before_window"]
    out.append(f"Последнее калибровочное окно цикла завершено раньше начала окна в "
               f"{tb['last_calibration_completed_before_window_start']} окнах из {tb['windows']}; наименьший промежуток "
               f"{num(tb['smallest_gap_s'], 4)} с. Начало окна взято как отметка завершения минус номинальная длина окна; "
               "та же проверка по монотонным отметкам записей выполнена в `crosscheck/lab_records.py`.\n")
    return out
