"""Пилот 76: в каких сравнениях разные решения правил изменили исход, а в каких только цену. Стандартная библиотека, вход: сохранённые сводки обоих этапов.

    python -B -X utf8 decisions76.py            # сверка с decisions76.json
    python -B -X utf8 decisions76.py --write    # записать decisions76.json и таблицы в DECISIONS76.md

Единица сравнения: тройка блоков с одним планом. Правила: К не меняет ничего, П меняет доступ обеих задач при высоком прогнозе, Д (этап 1) меняет доступ
задачи с меткой «активна», метку даёт план; Ф (этап 2) то же, метку вычисляет оцениватель 132. Исход записан у получателя."""
import json
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE.parents[1] / "common/pilot76_runs"
NAMES = {"K": "К", "P": "П", "D": "Д", "F": "Ф"}
CELLS = {"c1": "B в работе, 7 в секунду", "c2": "B в работе, 57 в секунду", "c3": "B завершена, 7 в секунду", "c4": "B завершена, 57 в секунду"}


def stage1():
    """{тройка: {правило: {ячейка, действие, доставка, повторы}}} по evaluate.json этапа 1."""
    out = defaultdict(dict)
    for run in json.loads((RUNS / "stage1/main_20261225/evaluate.json").read_text(encoding="utf-8"))["runs"]:
        for b in run["blocks"]:
            out[b["triple"]][b["pilot_mode"]] = {
                "cell": b["cell"], "act": {s: b["tasks"][s]["execution"]["action"] for s in "AB"},
                "delivered": {s: b["joint"][s] == "delivered" for s in "AB"}, "repeats": {s: len(b["tasks"][s]["losses"]["repeats"]) for s in "AB"}}
    return dict(out)


def stage2():
    """То же по независимому пересчёту сырых журналов этапа 2."""
    out = defaultdict(dict)
    for b in json.loads((RUNS / "stage2/main_20261229/recount_exec.json").read_text(encoding="utf-8"))["blocks"]:
        t = b["tasks"]
        out[b["triple"]][b["mode"]] = {
            "cell": b["cell"], "act": {s: t[s]["assigned"] for s in "AB"},
            "delivered": {s: t[s]["outcome"] == "delivered" for s in "AB"}, "repeats": {s: t[s]["repeats"] for s in "AB"}}
    return dict(out)


def compare(triples, a, b):
    """По ячейкам: троек, где действия разные; среди них исход B другой, исход A другой, повтор A потребовался только под одним правилом."""
    out = {}
    for cell in CELLS:
        mine = [(t[a], t[b]) for t in triples.values() if t[a]["cell"] == cell]
        differ = [(x, y) for x, y in mine if x["act"] != y["act"]]
        count = lambda pairs: {"B": sum(x["delivered"]["B"] != y["delivered"]["B"] for x, y in pairs), "A": sum(x["delivered"]["A"] != y["delivered"]["A"] for x, y in pairs),
                               "повтор A": sum((x["repeats"]["A"] > 0) != (y["repeats"]["A"] > 0) for x, y in pairs)}
        same = [p for p in mine if p[0]["act"] == p[1]["act"]]
        out[cell] = {"троек": len(mine), "действия разные": len(differ), "среди разных": count(differ), "среди одинаковых": count(same)}
    return out


def result():
    one, two = stage1(), stage2()
    assert len(one) == len(two) == 48 and all(len(t) == 3 for t in (*one.values(), *two.values()))
    return {"этап 1": {f"{NAMES[a]}-{NAMES[b]}": compare(one, a, b) for a, b in (("K", "P"), ("K", "D"), ("P", "D"))},
            "этап 2": {f"{NAMES[a]}-{NAMES[b]}": compare(two, a, b) for a, b in (("K", "P"), ("K", "F"), ("P", "F"))}}


def tables(r):
    lines = ["| Этап | Пара | Условие | троек | действия разные | исход B другой | исход A другой | повтор A только у одного |", "|---|---|---|---:|---:|---:|---:|---:|"]
    for stage, pairs in r.items():
        for pair, cells in pairs.items():
            for cell, x in cells.items():
                if x["действия разные"]:
                    d = x["среди разных"]
                    lines.append(f"| {stage[-1]} | {pair} | {CELLS[cell]} | {x['троек']} | {x['действия разные']} | {d['B']} | {d['A']} | {d['повтор A']} |")
    return "\n".join(lines)


def main():
    r = result()
    text = json.dumps(r, ensure_ascii=False, indent=1) + "\n"
    if "--write" in sys.argv[1:]:
        (HERE / "decisions76.json").write_text(text, encoding="utf-8", newline="\n")
        doc = HERE / "DECISIONS76.md"
        head, rest = doc.read_text(encoding="utf-8").split("<!-- table -->\n", 1)
        doc.write_text(head + "<!-- table -->\n" + tables(r) + "\n<!-- /table -->" + rest.split("<!-- /table -->", 1)[1], encoding="utf-8", newline="\n")
    same = (HERE / "decisions76.json").read_text(encoding="utf-8") == text
    print(tables(r))
    print("среди троек с одинаковыми действиями исход или повтор различался:", sum(sum(x["среди одинаковых"].values()) for p in r.values() for c in p.values() for x in c.values()))
    print("совпадает с decisions76.json:", "да" if same else "нет")
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main())
