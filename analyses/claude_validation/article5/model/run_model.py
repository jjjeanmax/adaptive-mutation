"""Run the admission model and write results.json and RESULTS.md (both generated).

EVIDENCE KIND: MODEL. Usage:

    python -B run_model.py            # print which harms are possible
    python -B run_model.py --write    # also rewrite results.json and RESULTS.md
    python -B run_model.py --check    # fail if the stored results.json differs

RESULTS.md shows only "possible / impossible" for every variant and scenario and
the shortest order of events for every possible harm. The counts of
interleavings stay in results.json as a record of the enumeration; they are not
printed as shares because they depend on the granularity of events and on the
list of scenarios (see crosscheck/independent_model.py).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import admission_model as M  # noqa: E402

HARM_RU = {
    "stale_apply": "применено устаревшее решение",
    "stale_after_newer": "устаревшее применено после более нового решения той же задачи",
    "same_decision_twice": "одно решение применено дважды",
    "two_decisions_one_version": "два разных решения применены на одной версии ресурса",
    "live_refused": "решение для действующей задачи не применено (повторной подготовки в модели нет)",
    "live_refused_unchanged": "то же при неизменных задаче, сроке и ресурсе",
    "undetermined_coordinator": "координатор не знает исхода",
    "silent_application": "применение не видно ни в одном журнале",
    "false_record": "записан отказ, а изменение применено",
}
HARM_SHORT = {
    "stale_apply": "устаревшее",
    "stale_after_newer": "устаревшее после нового",
    "same_decision_twice": "одно решение дважды",
    "two_decisions_one_version": "два решения на одной версии",
    "live_refused": "решение не применено",
    "live_refused_unchanged": "отказ без изменений",
    "undetermined_coordinator": "исход неизвестен координатору",
    "silent_application": "применение вне журналов",
    "false_record": "ложная запись об отказе",
}
VARIANT_RU = {
    "a": "(а) только предварительная проверка",
    "b": "(б) повторная проверка у координатора",
    "c": "(в) условное применение по версии у исполнителя",
    "d": "(г) сохранение конфигурации",
    "a_reg": "(а+) как (а), исполнитель помнит решения",
    "b_reg": "(б+) как (б), исполнитель помнит решения",
    "c_noreg": "(в−) как (в), исполнитель не помнит решения",
}
FAULT_RU = {
    "none": "без неисправности",
    "task_change": "задача завершилась или сменила версию между проверкой и использованием",
    "touch": "счётчик версии задачи изменился, сама задача не изменилась (добавлено)",
    "other_task_change": "завершилась посторонняя задача (добавлено)",
    "ack_lost": "потеряно последнее сообщение (подтверждение)",
    "two_decisions_in_order": "два решения подряд, сообщения доставлены по порядку (сравнение для перестановки, добавлено)",
    "reorder": "перестановка двух сообщений",
    "duplicate": "повтор сообщения",
    "parallel": "две параллельные задачи на один ресурс",
    "expiry": "истечение срока решения",
    "partial": "частичное исполнение: применено, запись и подтверждение не сделаны",
    "ack_lost_then_retry": "потеря подтверждения и повторная отправка команды (добавлено)",
    "partial_then_retry": "частичное исполнение и повторная отправка команды (добавлено)",
}
FORCED_RU = {
    "ack_lost": "Потеря подтверждения задана сценарием: другого хода событий в нём нет.",
    "duplicate": "Доставка обеих копий задана сценарием: вторая копия всегда доходит.",
    "partial": "Остановка исполнителя до записи в журнал задана сценарием.",
    "ack_lost_then_retry": "Потеря подтверждения и повторная отправка заданы сценарием.",
    "partial_then_retry": "Остановка исполнителя и повторная отправка заданы сценарием.",
}
INVARIANT_RU = {
    "no_stale_application": "Решение не применяется после изменения задачи или истечения срока",
    "no_stale_application_after_a_newer_one": "Устаревшее решение не применяется после более нового решения той же задачи",
    "no_decision_applied_twice": "Одно решение не применяется дважды",
    "one_change_per_resource_version": "Два разных решения, подготовленных на одной версии ресурса, не применяются оба",
    "live_task_is_served": "Решение для неизменной задачи с неистёкшим сроком применяется",
    "no_refusal_without_change": "Нет отказа, пока задача, срок и ресурс не изменились",
    "coordinator_knows_outcome": "Журнал координатора сам устанавливает, применено ли изменение",
    "journals_know_outcome": "Журналы координатора и исполнителя вместе устанавливают каждое применение",
    "no_false_refusal_record": "Координатор не записывает отказ для применённого изменения",
}


def possible_harms(cell: dict) -> list[str]:
    return [flag for flag in M.FLAGS if cell["possible"][flag]]


def markdown(result: dict) -> str:
    cells = {(c["scenario"], c["variant"]): c for c in result["cells"]}
    main = result["main_variants"]
    lines = [
        "# Расчётная модель окончательного допуска: что возможно и что невозможно",
        "",
        "**Вид свидетельства: расчётная модель.** Файл создан программой `run_model.py`; руками не правится.",
        "Это не измерение. Опыты, для которых строилась модель, учебные; о корпоративных системах модель ничего не утверждает.",
        "",
        "## 1. Как читать",
        "",
        "Для каждого варианта допуска и каждого сценария модель перебирает все порядки событий и отвечает на один вопрос:",
        "**возможен** ли данный вид вреда (есть хотя бы один порядок событий, который к нему приводит) или **невозможен** (такого порядка нет).",
        "Для каждого возможного вреда приведена кратчайшая последовательность событий.",
        "",
        "Числа чередований здесь не приводятся и в доли не переводятся. Причины:",
        "",
        "1. Число чередований зависит от того, как мелко нарезаны события. Если убрать отдельные события подтверждения,",
        "   которые на сам вред не влияют, числа меняются, а ответы «возможен / невозможен» остаются прежними",
        "   (проверка: `crosscheck/independent_model.py`).",
        "2. При неудачной повторной проверке у варианта (б) сообщение не отправляется, и хвост событий исчезает.",
        "   Поэтому у вариантов разное общее число чередований одного и того же сценария.",
        "3. Сумма по сценариям зависит от списка сценариев. Пять сценариев из тринадцати добавлены мной,",
        "   а сценарий «два решения по порядку» почти целиком входит в сценарий перестановки.",
        "",
        "Сырые счётчики перебора лежат в `results.json` только как запись о том, что перебор выполнен и воспроизводится.",
        "",
        "Что в модели верно по построению, а не найдено перебором:",
        "",
        "- У варианта (в) применение устаревшего решения и повторное применение невозможны по определению.",
        "  Исполнитель одним неделимым шагом сравнивает ровно те величины, которыми в модели задано устаревание",
        "  (версия задачи меняется при каждом изменении задачи; признак истечения срока), а версия ресурса растёт при каждом применении.",
        "  Допущения: исполнитель владеет достоверной версией задачи; проверка и применение мгновенны относительно срока; часы одни.",
        "- У варианта (б) координатор читает версию ресурса и версию задачи мгновенно и без сообщения. Это допущение в пользу (б).",
        "- В модели нет повторной подготовки решения после отказа. «Решение для действующей задачи не применено» означает здесь",
        "  «отклонённое решение нужно готовить заново», а не окончательную потерю действия. В настоящем коде ветки статьи 5",
        "  новое решение после отказа готовится и применяется (`check_against_code.py`). Сколько стоит повторная подготовка",
        "  и как часто она нужна, модель не говорит: это не измерено.",
        "- Потеря подтверждения, доставка второй копии команды и остановка исполнителя до записи в журнал заданы своими сценариями",
        "  принудительно. «Во всех порядках событий» такого сценария — свойство сценария, а не найденная доля.",
        "",
        "## 2. Сводка по четырём основным вариантам",
        "",
        "В ячейке перечислены виды вреда, возможные при данном сценарии. «нет» — ни один вид вреда невозможен.",
        "",
        "| Сценарий | " + " | ".join(VARIANT_RU[v] for v in main) + " |",
        "|---|" + "---|" * len(main),
    ]
    for scenario in result["scenarios"]:
        row = []
        for variant in main:
            harms = possible_harms(cells[(scenario["name"], variant)])
            row.append("; ".join(HARM_SHORT[h] for h in harms) if harms else "нет")
        lines.append(f"| {FAULT_RU[scenario['name']]} | " + " | ".join(row) + " |")
    lines += [
        "",
        "Полные названия видов вреда: "
        + "; ".join(f"«{HARM_SHORT[flag]}» — {HARM_RU[flag]}" for flag in M.FLAGS) + ".",
        "",
        "## 3. Сценарии: таблицы и кратчайшие трассы",
        "",
    ]
    for scenario in result["scenarios"]:
        name = scenario["name"]
        lines.append(f"### {FAULT_RU[name]}")
        lines.append("")
        if name in FORCED_RU:
            lines.append(FORCED_RU[name] + " Поэтому результат подаётся как трасса, а не как доля.")
            lines.append("")
        lines.append("| Вариант | " + " | ".join(HARM_SHORT[flag] for flag in M.FLAGS) + " |")
        lines.append("|---|" + "---|" * len(M.FLAGS))
        for variant in result["variants"]:
            cell = cells[(name, variant)]
            lines.append(f"| {VARIANT_RU[variant]} | "
                         + " | ".join("возможен" if cell["possible"][flag] else "невозможен" for flag in M.FLAGS)
                         + " |")
        lines.append("")
        for variant in main:
            cell = cells[(name, variant)]
            for flag in possible_harms(cell):
                lines.append(f"- {VARIANT_RU[variant]}, «{HARM_RU[flag]}». Кратчайшая трасса:")
                for number, event in enumerate(cell["shortest"][flag], 1):
                    lines.append(f"    {number}. `{event}`")
        lines.append("")
    lines += [
        "Трассы вариантов (а+), (б+), (в−) лежат в `results.json`, поле `shortest`.",
        "",
        "## 4. Два решения на один ресурс: следствие правила, а не результат перебора",
        "",
        "Правило варианта (в) — одно изменение на версию ресурса. Второе решение, подготовленное до применения первого,",
        "видело прежнюю версию ресурса и получает отказ. Перебор это только подтверждает. Числа ниже относятся к сценарию",
        "двух параллельных задач и к принятой здесь нарезке событий (подтверждения — отдельные события, доставляемые по порядку):",
        "",
    ]
    for variant in main:
        structure = cells[("parallel", variant)].get("two_decisions_structure")
        if not structure:
            continue
        both, other = structure["both_prepared_before_first_application"], structure["otherwise"]
        lines.append(
            f"- {VARIANT_RU[variant]}: оба решения подготовлены до первого применения в {both['interleavings']} чередованиях; "
            f"из них помечены «два решения на одной версии» {both['two_decisions_one_version']}, "
            f"«решение не применено» {both['live_refused']}, без пометки вреда {both['without_any_harm_flag']}. "
            f"В остальных {other['interleavings']} чередованиях: «два решения на одной версии» "
            f"{other['two_decisions_one_version']}, «решение не применено» {other['live_refused']}, "
            f"без пометки вреда {other['without_any_harm_flag']}.")
    lines += [
        "",
        "Эти числа — проверка равносильности («отказ тогда и только тогда, когда оба решения подготовлены до первого применения»),",
        "а не доли и не частоты. Для чередований, где оба решения подготовлены до первого применения, модель не содержит исхода",
        "без пометки вреда ни у одного действующего варианта: либо применены оба решения, либо одно отклонено.",
        "Это пара зеркальных условий при отсутствии повторной подготовки. Вывод в пределах модели:",
        "второе решение, подготовленное до применения первого, получает отказ и требует повторной подготовки; цена этого не измерена.",
        "",
        "## 5. Инварианты и кратчайшие трассы нарушения",
        "",
    ]
    for name, info in result["invariants"].items():
        lines.append(f"### {INVARIANT_RU[name]}")
        lines.append("")
        for variant in result["variants"]:
            entry = info["by_variant"][variant]
            if entry["holds_in_all_scenarios"]:
                lines.append(f"- {VARIANT_RU[variant]}: выполняется во всех {len(result['scenarios'])} сценариях модели.")
            else:
                example = entry["shortest_counterexample"]
                lines.append(f"- {VARIANT_RU[variant]}: нарушается в сценариях: "
                             + ", ".join(entry["violated_in"]) + f". Кратчайшая трасса (сценарий {example['scenario']}):")
                for number, event in enumerate(example["trace"], 1):
                    lines.append(f"    {number}. `{event}`")
        lines.append("")
    lines += [
        "## 6. Проверка перебора второй моделью",
        "",
        "Четыре сценария (смена версии задачи, повтор сообщения, перестановка двух решений, две задачи на один ресурс)",
        "смоделированы второй раз независимо написанной программой `crosscheck/independent_model.py`.",
        "Она сравнивает конечные исходы обеих моделей по ячейкам «сценарий, вариант» и показывает, что число чередований",
        "меняется вместе с нарезкой событий, а ответы «возможен / невозможен» не меняются.",
        "Результат записан в `crosscheck/independent_model.json` и приведён в `README.md`.",
        "Остальные девять сценариев второй раз не моделировались.",
        "",
    ]
    return "\n".join(lines) + "\n"


def stored_form(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    result = M.run_all()
    text = stored_form(result)
    if args.check:
        stored = (HERE / "results.json").read_text(encoding="utf-8")
        if stored != text:
            print("results.json differs from a fresh run")
            return 1
        print("results.json equals a fresh run")
        return 0
    if args.write:
        (HERE / "results.json").write_text(text, encoding="utf-8", newline="\n")
        (HERE / "RESULTS.md").write_text(markdown(result), encoding="utf-8", newline="\n")
    print("possible harms (model, not a measurement); 'none' = no harm is possible")
    for cell in result["cells"]:
        print(f"{cell['scenario']:24}{cell['variant']:8}" + (", ".join(possible_harms(cell)) or "none"))
    for name, info in result["invariants"].items():
        print(name, {v: e["holds_in_all_scenarios"] for v, e in info["by_variant"].items()})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
