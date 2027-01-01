"""Восемь условий серии одной таблицей: четыре способа доступа, без смены и со сменой, оба клиента.

    python3 -B analysis/conditions.py --series-dir ПАПКА_СЕРИИ

Подходит для репетиции (8 испытаний) и для основной серии (240). Ничего не записывает. Заново
проверяет целостность журналов. Код завершения 0, только если серия исполнена целиком и нарушений
нет. Числа репетиции показывают, что программы работают, в результаты опыта они не входят. Только
стандартная библиотека.
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "executor"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import a1exec  # noqa: E402
import metrics  # noqa: E402

NAMES = {"cached_ip": "прежний адрес", "refresh_after_failure": "обновление после неудачи",
         "resolve_each_request": "обновление перед каждым обращением", "gateway": "через шлюз"}
MODES = {"static": "без смены", "switch": "со сменой"}


def table(series_dir: Path) -> tuple:
    """Строки по условиям: (способ, режим, испытаний, {клиент: обслужено, потеряно, без ответа, пропуск, прочее})."""
    result = metrics.analyse(series_dir)
    verdict = a1exec.verify_series(series_dir)["verdict"]
    cells, runs = {}, Counter()
    for run in result["runs"].values():
        key = (run["strategy"], run["mode"])
        runs[key] += 1
        for role in metrics.ROLES:
            cell, got = cells.setdefault(key + (role,), Counter()), run[role]
            outcomes = got["outcomes"]
            skipped = outcomes["skipped_busy"] + outcomes["skipped_late"]
            lost = got["window_slots"] - got["n_ok"]
            cell.update(served=got["n_ok"], lost=lost, no_answer=outcomes["deadline_exceeded"], skipped=skipped,
                        other=lost - outcomes["deadline_exceeded"] - skipped, planned=got["window_slots"])
    rows = [(s, m, runs[s, m], {role: dict(cells[s, m, role]) for role in metrics.ROLES}) for s in NAMES for m in MODES if (s, m) in runs]
    return result, verdict, rows


def text(result: dict, verdict: str, rows: list) -> str:
    counts = result["status_counts"]
    out = ["Серия %s: назначено испытаний %d, исполнено %d, технических отказов %d, не начато %d, проверка целостности: %s." % (
        result["kind"], result["assigned_runs"], counts["executed"], counts["technical_failure"], counts["not_started"], verdict), "",
           "В ячейке: обслужено из плановых моментов окна от 10 до 30 с; в скобках без ответа в срок + пропуск запуска + прочие ошибки.", "",
           "| Способ исследуемого клиента | Режим | Испытаний | Исследуемый клиент | Штатный клиент |", "|---|---|---:|---|---|"]
    for strategy, mode, number, by in rows:
        cells = ["%d из %d (%d + %d + %d)" % (c["served"], c["planned"], c["no_answer"], c["skipped"], c["other"])
                 for c in (by[role] for role in metrics.ROLES)]
        out.append("| %s (`%s`) | %s | %d | %s |" % (NAMES[strategy], strategy, MODES[mode], number, " | ".join(cells)))
    for mode, name in MODES.items():
        part = [by["legit"] for _, m, _, by in rows if m == mode]
        out += ["", "Штатный клиент %s: потеряно %d из %d, из них пропусков запуска %d." % (
            name, sum(c["lost"] for c in part), sum(c["planned"] for c in part), sum(c["skipped"] for c in part))]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--series-dir", required=True)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    args = parser.parse_args(argv)
    result, verdict, rows = table(Path(args.series_dir).resolve())
    print(text(result, verdict, rows), end="")
    complete = result["status_counts"]["executed"] == result["assigned_runs"] and len(rows) == len(NAMES) * len(MODES)
    return 0 if complete and verdict == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
