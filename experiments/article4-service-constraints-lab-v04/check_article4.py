#!/usr/bin/env python3
"""Проверка материалов статьи 4 без запуска стендов.

    python3 check_article4.py files        контрольные суммы файлов лабораторной
    python3 check_article4.py admit107     основной опыт: внутренняя согласованность открытых таблиц
    python3 check_article4.py numeric      расчётная сетка: 1600 и 1920 задач решаются заново
    python3 check_article4.py windows      прежние серии: сводные числа по таблице 1532 окон
    python3 check_article4.py series       серии r01-r04 заново по их журналам
    python3 check_article4.py indicators   числа статьи 4 против открытых файлов
    python3 check_article4.py all          всё перечисленное

Ключ --fetch у series и all скачивает из истории git журналы серий r05-r08 (около 30 МБ), считает
заново и эти серии, и всю таблицу окон. Рабочая копия не меняется: пересчёт идёт во временной папке.
Программы и журналы опыта admit107 не выложены, поэтому команда admit107 опыт не повторяет. Она
проверяет, что напечатанные числа не противоречат друг другу. Код завершения 0, если расхождений
нет, и 1, если они есть. Нужен Python 3.12, сторонних библиотек нет.

Для того, кто правит лабораторную: ключ --write у files и indicators обновляет SHA256SUMS.txt и
INDICATORS.md.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

LAB = Path(__file__).resolve().parent
SUMS = LAB / "SHA256SUMS.txt"
ADMIT = LAB / "admit107"
WINDOWS = LAB / "windows"
REPO_PATH = "experiments/article4-service-constraints-lab-v04"
JOURNALS_COMMIT = "1c11912b35417b47de0b30b1314ede63022ad3af"
ARCHIVES = {"r01": "evidence_20261213.zip", "r02": "r02/evidence_r02_20261213.zip", "r03": "r03/evidence_r03_20261213.zip",
            "r04": "r04/evidence_r04_20261213.zip", "r05": "r05/evidence_r05_20261214.zip", "r06": "r06/evidence_r06_20261214.zip",
            "r07": "r07/evidence_r07_20261214.zip", "r08": "r08/evidence.zip"}
BLOCKS = {"T1": 288, "T2": 288, "T3": 432}
POLICIES = ("none", "always", "untouched", "mean", "bound", "fresh", "running", "steer")
CALCULATED = ("each", "recent", "online", "middle")
TIME_FIELDS = ("analyzed_utc", "analysis_created_utc")


class Report:
    def __init__(self):
        self.good = self.wrong = 0

    def check(self, condition: bool, text: str, detail: str = "") -> bool:
        if condition:
            self.good += 1
        else:
            self.wrong += 1
        print(("ОК          " if condition else "РАСХОЖДЕНИЕ ") + text + ("" if condition or not detail else ": " + detail))
        return condition

    def group(self, text: str, problems: list, count: int) -> None:
        self.check(not problems and count > 0, "%s: сверено %d" % (text, count), "; ".join(problems[:5]))


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- контрольные суммы

def listed_files() -> list:
    """Все файлы лабораторной, кроме правимых описаний и следов работы программ."""
    out = []
    for path in sorted(LAB.rglob("*"), key=lambda p: p.relative_to(LAB).as_posix()):
        rel = path.relative_to(LAB)
        if (path.is_file() and "__pycache__" not in rel.parts and path != SUMS
                and rel.as_posix() not in ("README.md", "INDICATORS.md", "admit107/README.md")):
            out.append(rel.as_posix())
    return out


def files(report: Report, write: bool = False) -> None:
    have = {name: sha256((LAB / name).read_bytes()) for name in listed_files()}
    if write:
        SUMS.write_text("".join("%s  %s\n" % (have[n], n) for n in sorted(have)), encoding="utf-8", newline="\n")
    want = {}
    for line in SUMS.read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        want[name] = digest
    lost, extra = sorted(set(want) - set(have)), sorted(set(have) - set(want))
    wrong = [n for n in want if n in have and have[n] != want[n]]
    report.check(not lost and not wrong, "контрольные суммы файлов: %d из %d" % (len(want) - len(lost) - len(wrong), len(want)),
                 "; ".join((["нет " + n for n in lost] + ["изменён " + n for n in wrong])[:5]))
    if extra:
        print("            в списке сумм нет: " + ", ".join(extra[:5]) + (" и ещё %d" % (len(extra) - 5) if len(extra) > 5 else ""))


# ---------------------------------------------------------------- открытые таблицы admit107

NUMBER = re.compile(r"[+−-]?\d+(?: \d{3})*(?:,\d+)?")


class Printed:
    """Напечатанное число: значение и половина последнего знака, точнее его округление неизвестно."""

    def __init__(self, text):
        clean = text.replace(" ", "").replace("−", "-").replace(",", ".").lstrip("+")
        self.value = float(clean)
        self.half = 0.5 * 10 ** -len(clean.partition(".")[2]) if "." in clean else 0.0


def exact(value) -> Printed:
    out = Printed("0")
    out.value = value
    return out


def agree(a: Printed, b: Printed) -> bool:
    return abs(a.value - b.value) <= a.half + b.half + 1e-9


def numbers(cell: str) -> list:
    return [Printed(t) for t in NUMBER.findall(cell)]


def tables(path: Path) -> list:
    """Все таблицы файла: раздел, последняя строка жирного текста перед таблицей, заголовок, строки."""
    out, section, caption, rows = [], "", "", []
    for line in path.read_text(encoding="utf-8").splitlines() + [""]:
        if line.startswith("|"):
            rows.append([c.strip() for c in line.strip().strip("|").split("|")])
            continue
        if rows:
            out.append({"section": section, "caption": caption, "head": rows[0], "rows": rows[2:]})
            rows = []
        if line.startswith("## "):
            section, caption = line[3:].split(".")[0], ""
        elif line.startswith("**"):
            caption = line
    return out


def pick(found: list, section: str, part: str = "") -> dict:
    hit = [t for t in found if t["section"] == section and (not part or t["caption"].startswith("**" + part))]
    if len(hit) != 1:
        raise ValueError("таблица раздела %s %s найдена %d раз" % (section, part, len(hit)))
    return hit[0]


def admit_values() -> dict:
    """Числа RESULTS107.md и TABLES107.md. Доли, у которых напечатан счёт, считаются из счёта."""
    res, tab = tables(ADMIT / "RESULTS107.md"), tables(ADMIT / "TABLES107.md")
    out = {"data": {}, "main": [], "summary": {}, "parts": {}, "misses": {}, "pairs": {}, "orders": {}}
    for name, value in pick(res, "1")["rows"]:
        out["data"][name] = numbers(value)
    for t in [t for t in res if t["section"] == "2"]:
        if t["head"][1] == "Сравнение":
            for r in t["rows"]:
                a, b = re.findall(r"`(\w+)`", r[1])
                less, more = numbers(r[6])
                out["main"].append({"part": r[0], "a": a, "b": b, "what": "goal" if r[2].startswith("цель") else "broken",
                                    "different": numbers(r[3])[0], "difference": numbers(r[4])[0], "low": numbers(r[5])[0],
                                    "high": numbers(r[5])[1], "less": less, "more": more, "other": numbers(r[8])[0]})
        else:
            for r in t["rows"]:
                covered, blocks, share = numbers(r[1])
                out["summary"][r[0]] = {"covered": covered, "blocks": blocks, "share": share,
                                        **{re.search(r"`(\w+)`", h).group(1): numbers(c) for h, c in zip(t["head"][2:], r[2:])}}
    for part, blocks in BLOCKS.items():
        here = out["parts"][part] = {}
        t = pick(res, "3", part)
        assigned = numbers(t["caption"].split("назначено")[1])[0].value
        for r in t["rows"]:
            goal, broken, late = numbers(r[2]), numbers(r[5]), numbers(r[7])
            low, high = numbers(r[6])
            here[r[0].strip("`")] = {
                "goal_n": goal[0], "goal_printed": goal[1], "goal": exact(goal[0].value / blocks), "later_n": numbers(r[3])[0], "never_n": numbers(r[4])[0],
                "broken_n": broken[0], "broken_printed": broken[1], "broken": exact(broken[0].value / blocks), "broken_low": low, "broken_high": high,
                "late_n": late[0], "late_pct_printed": late[1], "late_pct": exact(100 * late[0].value / assigned),
                "late": exact(late[0].value / blocks), "kept": numbers(r[8])[0], "assigned": exact(assigned)}
        for r in pick(tab, "3", part)["rows"]:
            goal, broken, late = (numbers(c)[0] for c in r[1:4])
            here[r[0].strip("`")] = {"goal": goal, "broken": broken, "late": late}
        t = pick(tab, "1", part)
        for r in t["rows"]:
            here[r[0].strip("`")]["budget"] = {h.split()[1]: numbers(c) for h, c in zip(t["head"][1:], r[1:])}
        t = pick(tab, "2", part)
        for r in t["rows"]:
            here[r[0].strip("`")]["term"] = {h: numbers(c)[0] for h, c in zip(t["head"][1:], r[1:])}
    for r in pick(res, "4")["rows"]:
        name = r[0].strip("`")
        for i, part in enumerate(BLOCKS):
            found, gap = numbers(r[1 + 2 * i]), numbers(r[2 + 2 * i])
            here = out["parts"][part][name]
            here["missed_n"], here["touched_n"] = found
            here["missed_all"] = exact(found[0].value / BLOCKS[part])
            here["touched"] = exact(found[1].value / BLOCKS[part])
            if found[1].value:
                here["missed_touched"] = exact(found[0].value / found[1].value)
                here["gap"] = gap[0]
                if "broken_n" in here:
                    here["broken_touched"] = exact(here["broken_n"].value / found[1].value)
    for r in pick(tab, "4")["rows"]:
        a, b = re.findall(r"`(\w+)`", r[1])
        out["pairs"]["%s.%s.%s" % (r[0], a, b)] = {
            "goal": numbers(r[2])[0], "goal_low": numbers(r[3])[0], "goal_high": numbers(r[3])[1],
            "broken": numbers(r[4])[0], "broken_low": numbers(r[5])[0], "broken_high": numbers(r[5])[1], "late": numbers(r[6])[0]}
    for r in pick(tab, "5")["rows"]:
        out["orders"]["%s.%s" % (r[0].strip("`"), r[1])] = dict(zip(("goal", "goal_low", "goal_high", "broken", "broken_low", "broken_high"),
                                                                     numbers(r[2]) + numbers(r[3])))
    for row in out["main"]:
        out["main_%s.%s.%s" % (row["part"], row["a"], row["b"])] = row
    for name in POLICIES:
        out["whole_" + name] = {k: exact(sum(out["parts"][p][name][k].value for p in BLOCKS)) for k in ("goal_n", "broken_n")}
    return out


# ---------------------------------------------------------------- согласованность admit107

def tail(k: int, n: int, p: float) -> float:
    """Вероятность не больше k успехов из n."""
    return sum(math.exp(math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * math.log(p) + (n - i) * math.log(1 - p))
               for i in range(k + 1))


def exact_interval(k: int, n: int) -> tuple:
    """Точный двусторонний интервал 95 % для доли k из n (Клоппер и Пирсон)."""
    def solve(f, target):
        low, high = 1e-12, 1 - 1e-12
        for _ in range(60):
            mid = (low + high) / 2
            low, high = (mid, high) if f(mid) > target else (low, mid)
        return low
    return (solve(lambda p: tail(k - 1, n, p), 0.975) if k else 0.0), (solve(lambda p: tail(k, n, p), 0.025) if k < n else 1.0)


def quantile(level: float, n: int, p: float) -> int:
    k = 0
    while tail(k, n, p) < level:
        k += 1
    return k


def counts_for(cell: Printed, size: int) -> list:
    return [k for k in range(size + 1) if abs(k / size - cell.value) <= cell.half + 1e-9]


def freeze_list(report: Report) -> None:
    text = (ADMIT / "FREEZE107.md").read_text(encoding="utf-8")
    rows = re.findall(r"\| `([^`]+)` \| (\d+) \| `([0-9a-f]{64})` \|", text)
    want = re.search(r"Сумма списка[^`]*`([0-9a-f]{64})`", text).group(1)
    body = "".join("%s  %s\n" % (digest, name) for name, _, digest in sorted(rows, key=lambda r: r[0].lower()))
    report.check(len(rows) == 17 and sha256(body.encode()) == want, "FREEZE107: сумма списка из %d файлов получена из самого списка" % len(rows))
    commits = {m for n in ("SERIES107.md", "RESULTS107.md") for m in re.findall(r"`([0-9a-f]{40})`", (ADMIT / n).read_text(encoding="utf-8"))}
    report.check(commits == {"2c4e507dcbf30564d4d88b944bdcfda4b92aa0b9"}, "SERIES107 и RESULTS107 называют одну ревизию закрепления")


def admit107(report: Report) -> None:
    freeze_list(report)
    v = admit_values()
    parts, data = v["parts"], {k: [n.value for n in x] for k, x in v["data"].items()}
    runs = data["Годных запусков"][0]
    report.check(data["Блоков проверочной части"] == [sum(BLOCKS.values()), 1008, 0] and runs == 1008 * 15
                 and data["Попыток вместе с повторами"][0] == runs + data["Причины повторов"][0]
                 and data["Одинаковое действие двух политик в одном блоке, разный исход по цели"][1] == 1008 * 7,
                 "объём: 1008 блоков, по 15 запусков, попыток больше на число повторов, 7 пар на блок")
    bad, n = [], 0
    for part, blocks in BLOCKS.items():
        for name in POLICIES:
            p = parts[part][name]
            n += 1
            if p["goal_n"].value + p["later_n"].value + p["never_n"].value != blocks:
                bad.append("%s %s: три исхода не дают %d" % (part, name, blocks))
            for a, b in (("goal", "goal_printed"), ("broken", "broken_printed"), ("late_pct", "late_pct_printed")):
                if not agree(p[a], p[b]):
                    bad.append("%s %s: %s" % (part, name, a))
    report.group("к сроку, позже и не достигнута складываются в число блоков, доли равны счёту", bad, n)
    bad, n = [], 0
    for part, blocks in BLOCKS.items():
        for name in POLICIES:
            p = parts[part][name]
            low, high = exact_interval(int(p["broken_n"].value), blocks)
            n += 1
            if not agree(exact(low), p["broken_low"]) or not agree(exact(high), p["broken_high"]):
                bad.append("%s %s: %.4f и %.4f" % (part, name, low, high))
    report.group("точные интервалы доли нарушений посчитаны заново", bad, n)
    bad, n = [], 0
    for part, row in v["summary"].items():
        if row["blocks"].value != BLOCKS[part] or not agree(exact(row["covered"].value / BLOCKS[part]), row["share"]):
            bad.append(part + ": одновременное покрытие")
        for name in POLICIES:
            n += 1
            if [x.value for x in row[name]] != [parts[part][name]["goal_n"].value, parts[part][name]["broken_n"].value]:
                bad.append("%s %s" % (part, name))
    report.group("сводка по условиям равна подробным таблицам", bad, n)
    bad = []
    for row in v["main"]:
        label, blocks = "%s %s и %s" % (row["part"], row["a"], row["b"]), BLOCKS[row["part"]]
        a, b = parts[row["part"]][row["a"]], parts[row["part"]][row["b"]]
        what, other = row["what"], "broken" if row["what"] == "goal" else "goal"
        less, more = int(row["less"].value), int(row["more"].value)
        if (more - less) != a[what + "_n"].value - b[what + "_n"].value:
            bad.append(label + ": счёт пар")
        if not agree(exact((more - less) / blocks), row["difference"]) or not agree(exact(a[other].value - b[other].value), row["other"]):
            bad.append(label + ": разности")
        if less + more > row["different"].value or more:
            bad.append(label + ": блоков с разным действием меньше, чем с разным исходом")
        ends = (-quantile(0.975, blocks, less / blocks) / blocks, -quantile(0.025, blocks, less / blocks) / blocks)
        if abs(ends[0] - row["low"].value) > 2 / blocks or abs(ends[1] - row["high"].value) > 2 / blocks:
            bad.append(label + ": интервал %.3f и %.3f" % ends)
        if 8 * 2 * 0.5 ** (less + more) >= 1e-4:
            bad.append(label + ": знаковый тест")
    report.group("восемь главных сравнений: счёт, разности, интервалы, знаковый тест с поправкой на восемь", bad, len(v["main"]))
    bad = []
    for key, row in v["pairs"].items():
        part, a, b = key.split(".")
        for what in ("goal", "broken", "late"):
            first, second = parts[part][a][what], parts[part][b][what]
            if not agree(exact(first.value - second.value), _wide(row[what], first, second)):
                bad.append("%s: %s" % (key, what))
        if not row["goal_low"].value <= row["goal"].value <= row["goal_high"].value or not row["broken_low"].value <= row["broken"].value <= row["broken_high"].value:
            bad.append(key + ": разность вне интервала")
    report.group("остальные пары: разности равны разностям долей", bad, len(v["pairs"]))
    bad, n = [], 0
    for part, blocks in BLOCKS.items():
        for name in POLICIES:
            p = parts[part][name]
            for i, what in enumerate(("goal_n", "broken_n")):
                n += 1
                options = [counts_for(cell[i], blocks // 6) for cell in p["budget"].values()]
                if not all(options) or not sum(o[0] for o in options) <= p[what].value <= sum(o[-1] for o in options):
                    bad.append("%s %s %s" % (part, name, what))
    report.group("разбивка по остатку бюджета складывается в общий счёт при равном числе блоков", bad, n)
    bad, n = [], 0
    for part in BLOCKS:
        for name in POLICIES:
            p, n = parts[part][name], n + 1
            row = [x.value for x in p["term"].values()]
            if row != sorted(row) or not agree(p["goal"], p["term"]["1000"]):
                bad.append("%s %s" % (part, name))
    report.group("доля целей растёт со сроком и при 1000 мс равна главной таблице", bad, n)
    bad, n = [], 0
    for part, blocks in BLOCKS.items():
        for name in POLICIES[3:] + CALCULATED:
            p, n = parts[part][name], n + 1
            if not p["missed_n"].value <= p["touched_n"].value <= blocks or not counts_for(p["goal"], blocks) or not counts_for(p["broken"], blocks):
                bad.append("%s %s" % (part, name))
            if name == "bound" and p["missed_n"].value > blocks - v["summary"][part]["covered"].value:
                bad.append(part + ": промахов bound больше, чем блоков без одновременного покрытия")
    report.group("промахов не больше, чем задетых блоков, доли расчётных строк отвечают целому числу блоков", bad, n)
    bad = [key for key, row in v["orders"].items()
           if not row["goal_low"].value <= row["goal"].value <= row["goal_high"].value or not row["broken_low"].value <= row["broken"].value <= row["broken_high"].value]
    report.group("перестановки порядка: среднее лежит в своём промежутке", bad, len(v["orders"]))
    report.check(v["whole_steer"]["broken_n"].value == 85 and v["whole_bound"]["broken_n"].value == 28 and v["whole_mean"]["broken_n"].value == 106
                 and v["whole_steer"]["goal_n"].value == 322, "суммы по всему ряду: 85, 28 и 106 нарушений, 322 цели у steer")
    refused = [round(parts[p]["bound"]["kept"].value * b) for p, b in BLOCKS.items()]
    report.check(sum(refused) == 77 + 223, "отказы bound: %s, вместе %d, столько же даёт разбивка по причинам" % (refused, sum(refused)))
    print("            Это проверка печати и счёта. Сам опыт по открытым файлам повторить нельзя.")


def _wide(row: Printed, *others: Printed) -> Printed:
    """То же число с добавленной неточностью других: разность округлённых чисел известна с точностью до суммы половин."""
    out = exact(row.value)
    out.half = row.half + sum(x.half for x in others)
    return out


# ---------------------------------------------------------------- расчётная сетка

def same_text(a: Path, b: Path) -> bool:
    return a.read_bytes().replace(b"\r\n", b"\n") == b.read_bytes().replace(b"\r\n", b"\n")


def run(args: list, cwd: Path) -> None:
    done = subprocess.run([sys.executable, "-B", "-X", "utf8", *map(str, args)], cwd=cwd, capture_output=True, text=True, encoding="utf-8", check=False)
    if done.returncode:
        raise RuntimeError("%s: код %d, %s" % (args[0], done.returncode, done.stderr[-300:]))


def numeric(report: Report) -> None:
    source = LAB / "numeric"
    straight = other = 0
    for line in (source / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
        want, name = line.split("  ", 1)
        data = (source / name).read_bytes()
        straight += sha256(data) == want
        other += sha256(data) != want and sha256(data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")) == want
    report.check(straight + other == 11, "numeric/MANIFEST.sha256: совпали %d файлов, ещё %d совпадают при концах строк CRLF" % (straight, other))
    with tempfile.TemporaryDirectory(prefix="article4_") as temp:
        work = Path(temp) / "numeric"
        shutil.copytree(source, work, ignore=shutil.ignore_patterns("*.csv", "summary_*.json", "supplementary_checks.json", "inputs.json", "__pycache__"))
        run(["reproduce.py"], work)
        run(["extended_checks.py"], work)
        names = sorted(p.name for p in source.iterdir() if p.suffix in (".csv", ".json"))
        wrong = [n for n in names if not (work / n).is_file() or not same_text(source / n, work / n)]
        report.check(len(names) == 7 and not wrong, "сетка 1600 и 1920 задач решена заново: файлов %d, отличий %d" % (len(names), len(wrong)), ", ".join(wrong))


# ---------------------------------------------------------------- прежние серии

def window_rows() -> list:
    with open(WINDOWS / "data" / "windows.csv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    for w in rows:
        for head in "XUb":
            w[head] = [float(w[head + str(i)]) if w[head + str(i)] else None for i in range(1, 5)]
        w["new"] = int(w["failed_ops"]) - int(w["failed_prefix_ops"])
    return rows


def below(x: list, limit: list) -> bool:
    return all(a is not None and a <= b for a, b in zip(x, limit))


def window_values() -> dict:
    rows = window_rows()
    forecast = [w for w in rows if w["U"][0] is not None]
    checked = [w for w in forecast if w["stage"] == "evaluation"]

    def share(found):
        return {"covered": exact(sum(below(w["X"], w["U"]) for w in found)), "windows": exact(len(found))}
    out = {"all": exact(len(rows)), "forecast": share(forecast), "evaluation": share(checked),
           "changed": share([w for w in forecast if w["action"] != "a0"]), "kept": share([w for w in forecast if w["action"] == "a0"]),
           "delayed": share([w for w in checked if float(w["applied_delay_s"] or 0)]),
           "not_delayed": share([w for w in checked if not float(w["applied_delay_s"] or 0)])}
    groups = {}
    for w in forecast:
        k = groups.setdefault((w["series"], w["cycle"]), [0, 0])
        k[0] += below(w["X"], w["U"])
        k[1] += 1
    g, k, n = len(groups), sum(a for a, _ in groups.values()), sum(b for _, b in groups.values())
    error = math.sqrt(g / (g - 1) * sum((a - k / n * b) ** 2 for a, b in groups.values())) / n
    out["groups"] = {"number": exact(g), "min": exact(min(a / b for a, b in groups.values())), "max": exact(max(a / b for a, b in groups.values())),
                     "low": exact(k / n - 2.228 * error), "high": exact(k / n + 2.228 * error)}   # 2,228: распределение Стьюдента, 10 степеней свободы
    out["width"] = exact(statistics.median(w["U"][1] / w["X"][1] for w in forecast))
    changes = [w for w in checked if w["series"] in ("r07", "r08") and w["action"] != "a0"]
    out["price"] = {"windows": exact(len(changes)), "with_failure": exact(sum(w["new"] > 0 for w in changes)), "failures": exact(sum(w["new"] for w in changes)),
                    "operations": exact(160 * len(changes)),
                    "address_max": exact(max(w["new"] for w in changes if w["action"] == "aE")), "address_min": exact(min(w["new"] for w in changes if w["action"] == "aE")),
                    "binding_max": exact(max(w["new"] for w in changes if w["action"] == "aS")), "binding_min": exact(min(w["new"] for w in changes if w["action"] == "aS")),
                    "kept": exact(sum(w["new"] for w in checked if w["series"] in ("r07", "r08") and w["action"] == "a0"))}

    def moved(source, target):
        table = {}
        for w in source:
            table.setdefault(w["action"], w["U"])
        return {"covered": exact(sum(below(w["X"], table[w["action"]]) for w in target)), "windows": exact(len(target))}
    out["r07_on_r08"] = moved([w for w in forecast if (w["series"], w["cycle"]) == ("r07", "2")], [w for w in rows if w["series"] == "r08" and w["stage"] != "pilot"])
    out["r03_on_r04"] = moved([w for w in forecast if w["series"] == "r03"], [w for w in rows if w["series"] == "r04" and w["stage"] == "calibration"])
    for series in ("r01", "r02", "r03", "r04", "r05", "r06", "r07", "r08"):
        here = [w for w in rows if w["series"] == series]
        item = out[series] = {"windows": exact(len(here)), **{s: exact(sum(w["stage"] == s for w in here)) for s in ("pilot", "calibration", "qualification", "evaluation")}}
        tested = [w for w in here if w["stage"] == "evaluation"]
        item["exceeded"] = exact(sum(not below(w["X"], w["U"]) for w in tested))
        item["changes"] = exact(sum(w["action"] != "a0" for w in tested))
        for policy in sorted({w["policy"] for w in tested}):
            mine = [w for w in tested if w["policy"] == policy]
            open_budget = [w for w in mine if w["b"][0] >= 0]
            item[policy] = {"windows": exact(len(mine)), "failures": exact(sum(w["new"] for w in mine)), "kept": exact(sum(w["action"] == "a0" for w in mine)),
                            "violated": exact(sum(not below(w["X"], w["b"]) for w in mine)), "open": exact(len(open_budget)),
                            "new_budget_violations": exact(sum(w["X"][0] > w["b"][0] for w in open_budget)),
                            "slow": exact(sum(w["X"][1] > w["b"][1] for w in mine))}
        for action in ("a0", "aE", "aS"):
            mine = [w for w in here if w["stage"] == "qualification" and w["action"] == action]
            item["qualified_" + action] = exact(sum(below(w["X"], w["U"]) for w in mine))
    return out


def windows(report: Report) -> None:
    sources = read_json(WINDOWS / "data" / "SOURCES.json")
    data = (WINDOWS / "data" / "windows.csv").read_bytes()
    report.check(sha256(data) == sources["table_sha256"], "сумма таблицы окон равна записанной в SOURCES.json")
    v = window_values()
    report.check(v["all"].value == sources["windows"] == 1532, "окон в таблице 1532")
    report.check(v["forecast"]["covered"].value == 937 and v["forecast"]["windows"].value == 990 and v["evaluation"]["covered"].value == 777
                 and v["evaluation"]["windows"].value == 828, "прогноз выполнен в 937 окнах из 990, в проверочных в 777 из 828")
    counted = Counter(w["series"] for w in window_rows())
    report.check([counted[s] for s in ARCHIVES] == [120, 224, 93, 75, 255, 255, 255, 255], "окон по сериям: %s" % ", ".join(str(counted[s]) for s in ARCHIVES))


def git(*args) -> tuple:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "MSYS_NO_PATHCONV": "1"}
    try:
        done = subprocess.run(["git", "-C", str(LAB), *args], capture_output=True, check=False, env=env)
    except FileNotFoundError:
        return 127, b"", "git не найден"
    return done.returncode, done.stdout, done.stderr.decode("utf-8", "replace")


def journals(name: str, fetched: list) -> bytes:
    """Архив журналов: из папки, если он в ней лежит, иначе из истории git."""
    here = LAB / ARCHIVES[name]
    if here.is_file():
        return here.read_bytes()
    address = "%s:%s/%s" % (JOURNALS_COMMIT, REPO_PATH, ARCHIVES[name])
    code, data, problem = git("cat-file", "blob", address)
    if code and not fetched:
        # в копии с полной историей --depth=1 укоротил бы видимую историю, поэтому он нужен только укороченной
        depth = ["--depth=1"] if git("rev-parse", "--is-shallow-repository")[1].strip() == b"true" else []
        code, _, problem = git("fetch", *depth, "origin", JOURNALS_COMMIT)
        fetched.append(code)
        code, data, problem = git("cat-file", "blob", address) if not code else (code, b"", problem)
    if code:
        raise RuntimeError("архив %s не получен: %s" % (name, problem[-200:]))
    return data


def without_time(path: Path):
    """Содержимое файла результата без отметок времени, путей и признака, который появляется после закрепления."""
    text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    if path.suffix != ".json":
        return text

    def clean(x):
        if isinstance(x, dict):
            return {k: clean(y) for k, y in x.items() if k not in TIME_FIELDS + ("path", "qualification_sha256", "frozen_qualification_matches")}
        return [clean(y) for y in x] if isinstance(x, list) else x
    return clean(json.loads(text))


def compare(report: Report, text: str, saved: Path, fresh: Path, skip=("paper_summary.json",)) -> None:
    names = sorted(p.relative_to(saved).as_posix() for p in saved.rglob("*") if p.is_file() and p.name not in skip)
    wrong = [n for n in names if not (fresh / n).is_file() or without_time(saved / n) != without_time(fresh / n)]
    report.check(bool(names) and not wrong, "%s: файлов результата %d, отличий %d" % (text, len(names), len(wrong)), ", ".join(wrong[:5]))


def series(report: Report, fetch: bool = False) -> None:
    with tempfile.TemporaryDirectory(prefix="article4_") as temp:
        lab = Path(temp) / "lab"
        shutil.copytree(LAB, lab, ignore=shutil.ignore_patterns("paper", "numeric", "windows", "admit107", "__pycache__"))
        for name, folder, stages in (("r01", lab, ("calibration", "evaluation")), ("r02", lab / "r02", ("calibration", "evaluation")),
                                     ("r03", lab / "r03", ("pilot", "calibration", "qualification", "evaluation"))):
            fresh = Path(temp) / (name + "_new")
            run(["restore_evidence.py"], folder)     # r02 читает журналы r01, r03 читает журналы r02, поэтому всё во временной копии папки
            for stage in stages:
                run(["analyze.py", "--data", "data", "--stage", stage, "--out", fresh / stage], folder)
            compare(report, name + " заново по журналам", folder / "analysis", fresh, ("ANALYSIS_FINDINGS_RU.md",))
        back, fresh = Path(temp) / "r04_back", Path(temp) / "r04_new"
        run(["restore_evidence.py", "--destination", back], lab / "r04")
        run(["analyze_calibration_outcomes.py", "--data", back / "data", "--out", fresh], lab / "r04")
        compare(report, "r04 заново по журналам", lab / "r04" / "analysis_final", fresh)
        if not fetch:
            print("ПРОПУЩЕНО   серии r05-r08: их журналы лежат в истории git, добавьте ключ --fetch")
            return
        fetched = []
        sums = read_json(WINDOWS / "data" / "SOURCES.json")["archives"]
        for name in ("r05", "r06", "r07", "r08"):
            data = journals(name, fetched)
            (lab / ARCHIVES[name]).write_bytes(data)
            report.check(sha256(data) == sums[name]["sha256"], "%s: архив журналов, %d байт, сумма верна" % (name, len(data)))
            back, fresh = Path(temp) / (name + "_back"), Path(temp) / (name + "_new")
            if name == "r08":
                with zipfile.ZipFile(lab / ARCHIVES[name]) as z:
                    z.extractall(back)
                programs = back / "source_snapshot" / REPO_PATH
                run(["r07/analyze.py", "--stage", "all", "--data", back / "data", "--out", fresh], programs)
                run(["r08/audit_transfer.py", "--evidence", back, "--out", Path(temp) / "transfer.json"], programs)
                report.check(same_text(Path(temp) / "transfer.json", LAB / "r08" / "transfer_audit.json"), "r08: перенос прежней таблицы посчитан заново")
            else:
                run([name + "/restore_evidence.py", "--destination", back], lab)
                run([name + "/analyze.py", "--stage", "all", "--out", fresh], back)
            compare(report, name + " заново по журналам", LAB / name / "analysis_final", fresh)
        run([WINDOWS / "extract.py", "--lab", lab, "--check"], lab)
        report.check(True, "таблица 1532 окон построена заново из восьми архивов и совпала")


# ---------------------------------------------------------------- показатели статьи

def all_values() -> dict:
    lab = {"numeric": {n: read_json(LAB / "numeric" / (n + ".json")) for n in ("summary_original", "summary_expanded", "supplementary_checks")},
           "r06": read_json(LAB / "r06" / "analysis_final" / "summary.json"), "r07": read_json(LAB / "r07" / "analysis_final" / "summary.json"),
           "r08": {"summary": read_json(LAB / "r08" / "analysis_final" / "summary.json"), "transfer": read_json(LAB / "r08" / "transfer_audit.json")}}
    lab["r06"]["revocations"] = revocations("r06")
    return {"admit": admit_values(), "windows": window_values(), **lab}


def revocations(name: str) -> dict:
    """Отзывы допуска и решения, изменённые отзывом, по поэпизодной таблице варианта с отзывом."""
    rows = []
    for cycle in ("cycle01", "cycle02"):
        with open(LAB / name / "analysis_final" / cycle / "evaluation" / "episodes.csv", encoding="utf-8", newline="") as f:
            rows += [r for r in csv.DictReader(f) if r["policy"] == "monitor"]
    return {"windows": len(rows), "revoked": sum(r["mask_revoked"] == "True" for r in rows),
            "changed": sum(r["mask_effect_on_action_same_input"] == "True" for r in rows)}


def lookup(tree, key: str) -> Printed:
    for step in key.split("/"):
        tree = tree[int(step)] if isinstance(tree, list) else tree[step]
    return tree if isinstance(tree, Printed) else exact(tree)


def indicators_text(book: dict) -> str:
    lines = ["# Показатели статьи 4 и откуда они взяты", "", *book["intro"], ""]
    for group in book["groups"]:
        lines += ["## " + group["title"], "", "Исходный набор: " + group["source"] + ".", "", "Программа: " + group["program"] + ".", "",
                  "Результат: " + group["result"] + ".", "", "| Показатель | Где в статье | Значение | Ключ |", "|---|---|---|---|"]
        for row in group["rows"]:
            shown = "; ".join(t.replace(".", ",").replace("-", "−") for _, t in row["values"])
            keys = [k.split("/", 1)[1] for k, _ in row["values"]]
            lines.append("| %s | %s | %s | %s |" % (row["name"], row["where"], shown, ", ".join("`%s`" % k for k in keys[:2]) + (" и далее" if len(keys) > 2 else "")))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def indicators(report: Report, write: bool = False) -> None:
    book, values, count = read_json(LAB / "indicators.json"), all_values(), 0
    for group in book["groups"]:
        wrong, here = [], 0
        for row in group["rows"]:
            for key, text in row["values"]:
                here += 1
                found = lookup(values, key)
                if not agree(Printed(text.replace(".", ",")), found):
                    wrong.append("%s: в статье %s, в файле %s" % (key, text, found.value))
        count += here
        report.group(group["title"], wrong, here)
    if write:
        (LAB / "INDICATORS.md").write_text(indicators_text(book), encoding="utf-8", newline="\n")
    report.check((LAB / "INDICATORS.md").read_text(encoding="utf-8") == indicators_text(book), "INDICATORS.md соответствует списку, чисел %d" % count)


# ---------------------------------------------------------------- запуск

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=("files", "admit107", "numeric", "windows", "series", "indicators", "all"))
    parser.add_argument("--fetch", action="store_true", help="скачать журналы серий r05-r08 из истории git и посчитать их заново")
    parser.add_argument("--write", action="store_true", help="обновить SHA256SUMS.txt (files) или INDICATORS.md (indicators)")
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    args = parser.parse_args(argv)
    report = Report()
    for name, call, options in (("files", files, {"write": args.write and args.what == "files"}), ("admit107", admit107, {}), ("numeric", numeric, {}),
                                ("windows", windows, {}), ("indicators", indicators, {"write": args.write and args.what == "indicators"}),
                                ("series", series, {"fetch": args.fetch})):
        if args.what in (name, "all"):
            try:
                call(report, **options)
            except Exception as exc:  # noqa: BLE001  испорченный файл даёт расхождение и не мешает остальным частям
                report.check(False, "%s: проверка прервана" % name, "%s: %s" % (type(exc).__name__, exc))
    print("Проверок %d, расхождений %d" % (report.good + report.wrong, report.wrong))
    return 1 if report.wrong else 0


if __name__ == "__main__":
    sys.exit(main())
