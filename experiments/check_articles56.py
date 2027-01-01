#!/usr/bin/env python3
"""Проверка открытых материалов статей 5 и 6. Стенд, сеть и сторонние библиотеки не нужны.

Карточки и итоги опытов exec108, policy109 и policy111 лежат в ветке
claude/validation-20261222. Программа читает их прямо из git в одной закреплённой
ревизии, переключать рабочую копию не надо:

    git fetch origin claude/validation-20261222
    python3 experiments/check_articles56.py all

Команды:
    files   контрольные суммы десяти файлов, сумма списка в карточке exec108 и восемь открытых программ из неё
    order   карточки не менялись после закрепления и записаны раньше хода серии и итогов
    tables  согласие чисел внутри таблиц, знаковый тест с поправкой Холма для exec108
    docs    таблицы двух описаний о главных опытах (без первой серии статьи 5), часть чисел в предложениях
            и разделы 5 и 6 корневого README против итогов
    all     всё перечисленное

Код завершения: 0, если расхождений нет; 1, если есть; 2, если нужной ревизии нет в копии или команда названа неверно.
Журналов запусков программа не читает: они не открыты.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
from functools import lru_cache
from math import comb
from pathlib import Path

HERE = Path(__file__).resolve().parent
REVISION = "91f0ea105ec20a5fa9e6cd07027a6f2f197493b1"
BASE = "analyses/claude_validation/"
SUMS = {
    "article5/exec108/FREEZE108.md": "67f3449dcc2e4d01f113779f18ae79190dca85b12bde8910133a45f43778cf98",
    "article5/exec108/SERIES108.md": "8ace3e66af20e3c2eec9fd09f36146a5a3270297cfea1637a6c93fc5418f6786",
    "article5/exec108/RESULTS108.md": "03ababbc0453c64a3728233cc7adc30ea88913ebbf7cca7f9687d6735e046f7d",
    "article5/exec108/TABLES108.md": "34db0c49c7a6514d1710b9ee8d3c2e66a36c4a97a3ddeabc9bebb84498d405f3",
    "article6/policy109/FREEZE109.md": "95d8674b4bd92b8f167cef2e96a1df36431d5461231e8770a74b5663125a7e0b",
    "article6/policy109/SERIES109.md": "89a5e6afaad21f834677e99857aa0cd8fa386b737b1cc7290205635c24cc1b8a",
    "article6/policy109/RESULTS109.md": "d8717b1130f26b6750fbf31c5bb2202207280b7e66d02d1a61393390f3c63f44",
    "article6/policy111/FREEZE111.md": "41bcfc0d7de6c51525dde60c4b81c7789aaf2c26c8b948e431ff3ab0d18de277",
    "article6/policy111/SERIES111.md": "65f65f38914d6cc8278da63927b6162402ec53ff2c5fe98982e3dc198194ea97",
    "article6/policy111/RESULTS111.md": "b2bb1905fbcf61419f8fde2b64f25faa0e164c4f8242e5bcdc68f59c79e36dab",
}
# карточка, её коммит, коммит хода серии, коммит первых итогов
ORDER = {
    "exec108": ("article5/exec108/FREEZE108.md", "e42e2376c03e6ba75c449deaf767380aa05e550c",
                "7003065abbc49a044564018ca02dac7ccfffaaf1", "1f036b464540859e6f17acfc6a224ab95071694b"),
    "policy109": ("article6/policy109/FREEZE109.md", "35a44dd723d2a349f121aa2eef06217a4f95dc59",
                  "5b5920196d3a747a9e1a2ba6935ae3f7e44e6d4f", "c038dd4262226eed3bca0e3c0e55b841f879bcf5"),
    "policy111": ("article6/policy111/FREEZE111.md", "2d1b6b83071f4566d4e5c735c5581229273c9676",
                  "c1696316994498ff9005add32b04fd1f74f8b915", "98e96cdf381e6c23f2ff878abe32c5af57f6b007"),
}
DOC5, DOC6, ROOT = HERE / "ARTICLE5_MATERIALS.md", HERE / "ARTICLE6_MATERIALS.md", HERE.parent / "README.md"
OWN = ("1,7", "0,5", "0,001", "0,05", "0,1")  # размеры копий, граница для 0 из 2592, порог и норма из карточек
passed = failed = 0


def report(good: bool, text: str) -> None:
    global passed, failed
    passed, failed = passed + good, failed + (not good)
    print(("ОК          " if good else "РАСХОЖДЕНИЕ ") + text)


def git(*args: str, zone: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(HERE), *args], capture_output=True, env={**os.environ, "TZ": zone} if zone else None)


@lru_cache(maxsize=None)
def blob(path: str, revision: str = REVISION) -> bytes:
    got = git("show", f"{revision}:{BASE}{path}")
    if got.returncode:
        print(f"Не читается {path} в ревизии {revision}.\n" + got.stderr.decode("utf-8", "replace"), file=sys.stderr)
        raise SystemExit(2)
    return got.stdout


def text(path: str) -> str:
    return blob(path).decode("utf-8")


def rows(source: str) -> list[list[str]]:
    return [[c.strip() for c in line.strip().strip("|").split("|")] for line in source.splitlines() if line.startswith("|")]


def numbers(cell: str) -> list[float]:
    cell = re.sub(r"(?<=\d)[ \u00a0\u202f](?=\d{3}\b)", "", cell)
    return [float(x.replace("−", "-").replace("+", "").replace(",", ".")) for x in re.findall(r"[−+]?\d+(?:,\d+)?", cell)]


class Tally:
    """Считает сверки одной группы и помнит, что не сошлось."""

    def __init__(self, title: str) -> None:
        self.title, self.count, self.wrong = title, 0, []

    def near(self, got: float, want: float, tolerance: float, what: str) -> None:
        self.count += 1
        if abs(got - want) > tolerance:
            self.wrong.append(f"{what}: {got:g} и {want:g}")

    def same(self, got: object, want: object, what: str) -> None:
        self.count += 1
        if got != want:
            self.wrong.append(f"{what}: {got} и {want}")

    def close(self) -> None:
        report(self.count > 0 and not self.wrong, f"{self.title}: сверок {self.count}" + "".join("\n              " + w for w in self.wrong[:12]))


def files() -> None:
    for path, want in SUMS.items():
        report(hashlib.sha256(blob(path)).hexdigest() == want, f"сумма {path}")
    card = text("article5/exec108/FREEZE108.md")
    listed = re.findall(r"^\| `([^`]+)` \| \d+ \| `([0-9a-f]{64})` \|", card, re.M)
    joined = "".join(f"{value}  {name}\n" for name, value in sorted(listed, key=lambda r: r[0].lower()))
    report(len(listed) == 21 and hashlib.sha256(joined.encode()).hexdigest() in card, f"карточка exec108: сумма списка из {len(listed)} файлов")
    borrowed = [(name.removeprefix("base106/"), value) for name, value in listed if name.startswith("base106/")]
    same = [name for name, value in borrowed if hashlib.sha256(blob(f"article3/choice106/{name}")).hexdigest() == value]
    report(len(borrowed) == len(same) == 8, f"карточка exec108: программы base106 те же, что открыты в choice106, {len(same)} из {len(borrowed)}")


def order() -> None:
    for name, (path, card, series, results) in ORDER.items():
        report(blob(path, card) == blob(path), f"{name}: карточка после закрепления не менялась")
        for first, second, what in ((card, series, "карточка раньше хода серии"), (series, results, "ход серии раньше итогов"),
                                    (results, REVISION, "итоги входят в ревизию описания")):
            report(git("merge-base", "--is-ancestor", first, second).returncode == 0, f"{name}: {what}")
    first, second = ({r[2].strip("`") for r in rows(text(ORDER[n][0])) if len(r) == 3 and re.fullmatch(r"`[0-9a-f]{64}`", r[2])}
                     for n in ("policy109", "policy111"))
    report((len(first), len(second), len(first & second)) == (21, 38, 8),
           f"policy109 и policy111: в карточках {len(first)} и {len(second)} файлов, у {len(first & second)} сумма одна и та же")


def sign(less: int, more: int) -> float:
    total = less + more
    return min(1.0, 2 * sum(comb(total, i) for i in range(min(less, more) + 1)) / 2**total)


def agrees(value: float, printed: str) -> bool:
    return value < 0.0001 if printed.startswith("меньше") else abs(value - numbers(printed)[0]) < 0.00005001


def methods108() -> dict[str, list[str]]:
    return {r[0].strip("`"): r for r in rows(text("article5/exec108/RESULTS108.md")) if len(r) == 9 and r[0].startswith("`")}


def main108() -> list[list[str]]:
    return [r for r in rows(text("article5/exec108/RESULTS108.md")) if len(r) == 7 and r[0].startswith("`ground` против")]


def policies(number: int) -> dict[str, list[str]]:
    table = rows(text(f"article6/policy{number}/RESULTS{number}.md"))
    size = {109: 7, 111: 8}[number]
    start = next(i for i, r in enumerate(table) if r[:2] == ["Политика", "Цель к сроку"] and len(r) == size)
    found = {}
    for r in table[start + 2:]:
        if len(r) != size or r[0] == "Политика":
            break
        found[r[0].replace("политика ", "")] = r
    return found


def tables() -> None:
    group, method = Tally("exec108: исходы складываются в 720 блоков, доли и средние верны"), methods108()
    for name, r in method.items():
        (to, share), (later,), (never,), (late, percent) = (numbers(r[i]) for i in (2, 3, 4, 5))
        group.near(to + later + never, 720, 0, name)
        group.near(share, to / 720, 0.00051, name + ", доля")
        group.near(percent, 100 * late / 40207, 0.051, name + ", доля поздних записей")
        group.near(numbers(r[6])[0], late / 1440, 0.0051, name + ", на блок")
    group.same(len(method), 13, "способов")
    group.close()
    group, found = Tally("exec108: восемь назначенных сравнений, знаковый тест и поправка Холма"), []
    for r in main108():
        less, more = map(int, numbers(r[5]))
        other, goal = r[0].split("`")[3], r[1] == "цель к сроку"
        column, size = (2, 720) if goal else (5, 1440)
        gap = (numbers(method["ground"][column])[0] - numbers(method[other][column])[0]) / size
        group.near(numbers(r[3])[0], gap, 0.00051, f"{other}, {r[1]}, разность")
        if goal:
            group.near(more - less, gap * 720, 0.01, f"{other}, счёт блоков")
        found.append((sign(less, more), other, r[1], r[6]))
    top = 0.0
    for place, (p, other, what, printed) in enumerate(sorted(found)):
        top = max(top, min(1.0, p * (len(found) - place)))
        group.same(agrees(top, printed), True, f"{other}, {what}, p с поправкой {top:.5f}, напечатано {printed}")
    group.same(len(found), 8, "сравнений")
    group.close()
    group, shares = Tally("policy109: разности против счёта блоков и долей"), policies(109)
    for r in rows(text("article6/policy109/RESULTS109.md")):
        if len(r) == 8 and r[1] == "цель к сроку":
            less, more = numbers(r[4])
            group.near(numbers(r[2])[0], (more - less) / 1294, 0.00051, r[0] + ", цель")
            group.near(numbers(r[2])[0], numbers(shares["полный метод"][1])[0] - numbers(shares[r[0]][1])[0], 0.0011, r[0] + ", доли целей")
            group.near(numbers(r[6])[0], numbers(shares["полный метод"][3])[0] - numbers(shares[r[0]][3])[0], 0.0011, r[0] + ", норматив")
    group.same(len(shares), 11, "политик")
    group.close()
    group, shares = Tally("policy111: разности против долей по политикам"), policies(111)
    for r in rows(text("article6/policy111/RESULTS111.md")):
        if len(r) == 11 and re.fullmatch(r"\d", r[0]):
            one, two = (shares[x.replace("политика ", "")] for x in r[1].split(" и "))
            for column, source, tolerance in ((2, 1, 0.0011), (5, 3, 0.0011), (7, 4, 0.0011), (9, 6, 0.011)):
                group.near(numbers(r[column])[0], numbers(one[source])[0] - numbers(two[source])[0], tolerance, f"{r[1]}, столбец {column + 1}")
    group.same(len(shares), 8, "политик")
    group.close()


def prose(source: str) -> list[str]:
    """Дробные числа текста без таблиц, команд, ссылок и номеров."""
    source = re.sub(r"```.*?```", "", source, flags=re.S)
    return re.findall(r"(?<![\d,.])[−+]?\d+,\d+(?![\d,])", "\n".join(s for s in source.splitlines() if not s.startswith(("|", "["))))


def said(source: str, pattern: str) -> list[float]:
    """Все числа того места описания, которое подходит под образец."""
    found = re.search(pattern, re.sub(r"\s+", " ", source))
    return numbers(re.sub(r"`[^`]*`", "", found.group(0))) if found else []


def phrases() -> None:
    """Числа в предложениях и в таблице состава опытов."""
    five, six, method = DOC5.read_text(encoding="utf-8"), DOC6.read_text(encoding="utf-8"), methods108()
    results = text("article5/exec108/RESULTS108.md")
    facts = {r[0]: numbers(r[1]) for r in rows(results) if len(r) == 2}
    goal, later, late = ({name: int(numbers(r[i])[0]) for name, r in method.items()} for i in (2, 3, 5))
    blocks, kept = int(facts["Блоков проверочной части"][0]), int(facts["Блоков, где подозрение не снято (по ним считается цель)"][0])
    written = int(said(results, r"всего назначено [\d ]+ записей")[0])
    saved = late["keyed"] - late["ground"]
    group = Tally("описание статьи 5: числа предложений")
    for pattern, want in (
        (r"Объём \| .*? запусков", [blocks, facts["Годных запусков"][0]]),
        (r"Подозрение сохраняется в .*? по всем \d+", [kept, blocks - kept, kept, blocks]),
        (r"прошло не больше \d+ мс", said(results, r"Срок равен \d+ мс")),
        (r"не принята за \d+ мс", said(results, r"не принята за \d+ мс")),
        (r"Всего назначено [\d ]+ записей", [written]),
        (r"Наблюдение длится \d+ мс", said(results, r"до конца наблюдения \(\d+ мс")),
        (r"достигнута при `retry`: .*? против \d+\.", [goal["retry"], goal["ground"]]),
        (r"поздних записей, \d+ против \d+\.", [late["retry"], late["ground"]]),
        (r"дал `once`, .*? блоках", [late["once"], goal["once"]]),
        (r"У `ground` на \d+ поздн.*? %", [saved, round(100 * (late["keyed"] - late["keyed_basis"]) / saved)]),
        (r"Из \d+ блоков, где при `ground` .*? в \d+ она", [kept - goal["ground"], later["ground"]]),
        (r"\+\d,\d+, интервал в таблицах", [round(late["ground"] / blocks, 2)]),
    ):
        group.same(said(five, pattern), want, pattern)
    group.close()
    nine, eleven = (rows(text(f"article6/policy{n}/FREEZE{n}.md")) for n in (109, 111))
    size, terms = ({r[0]: numbers(r[1]) for r in table if len(r) == 2} for table in (nine, eleven))
    parts = {r[0]: [numbers(c) for c in r[1:5]] for r in reversed(rows(text("article6/policy109/RESULTS109.md"))) if len(r) == 6}
    group = Tally("описание статьи 6: числа предложений")
    for pattern, want in (
        (r"Объём основной серии \| .*? запусков \| .*? запусков", size["Объём"][:3] + terms["Объём"][:3]),
        (r"Исключено блоков \| .*? \| \d+ \|", [*parts["основная"][2], *parts["основная"][1], 0]),
        (r"Дополнительно \| \d+ блоков .*?; \d+ блоков", [*parts["без нарушителя"][1], *parts["вне трёх реквизитов"][1]]),
        (r"собрал \d+ порций из \d+", size["Цель"] + terms["Цель"]),
        (r"Срок равен \d+, \d+ или \d+ с", size["Темп нарушителя"]),
        (r"Срок равен \d+, \d+ или \d+ с", terms["Темп"]),
        (r"позже чем через \d+ мс", size["Цена"][2:]),
        (r"больше, чем \d+ плюс \d+ %", terms["Цена"][:2]),
        (r"Разрешённая доля таких инцидентов \d,\d", size["Разрешённая доля инцидентов с нарушенным нормативом"]),
        (r"доля целей растёт .*? до \d,\d+", [numbers(policies(111)["4"][i])[0] for i in (1, 3)]),
        (r"поздних записей при ней .*? к сроку", [numbers(policies(111)["4"][i])[0] for i in (7, 6)]),
    ):
        group.same(said(six, pattern), want, pattern)
    for name in ("policy109", "policy111"):
        _, card, series, _ = ORDER[name]
        row = next(r for r in rows(six) if len(r) == 5 and r[1] == f"`{card}`")
        for cell, commit in ((row[2], card), (row[3], series)):
            stamp = git("show", "-s", "--format=%cd", "--date=format-local:%H:%M", commit, zone="MSK-3").stdout.decode().strip()
            group.same(bool(stamp) and cell.endswith(stamp), True, f"{name}, время коммита {commit[:9]} {stamp or 'не получено'}")
        group.same(row[4] in text(f"article6/{name}/RESULTS{name[-3:]}.md"), True, f"{name}, время серии")
    group.close()


def docs() -> None:
    five, six = DOC5.read_text(encoding="utf-8"), DOC6.read_text(encoding="utf-8")
    group = Tally("описания: суммы и ревизии")
    for path, want in SUMS.items():
        group.same(want in (five if path.startswith("article5") else six), True, path)
    for name, (_, *commits) in ORDER.items():
        for commit in commits[:2]:
            group.same(commit in (five if name == "exec108" else six), True, f"{name}, {commit[:9]}")
    group.close()
    group, method = Tally("описание статьи 5: таблицы против RESULTS108 и TABLES108"), methods108()
    chosen = {(r[0].split("`")[3], r[1]): numbers(r[3]) + numbers(r[4]) for r in main108()}
    others = {(r[0].split("`")[3], r[1]): numbers(r[2]) + numbers(r[3]) for r in rows(text("article5/exec108/TABLES108.md"))
              if len(r) == 5 and r[0].startswith("`ground` против")}
    shown = compared = 0
    for r in rows(five):
        name = r[0].strip("`")
        if name not in method:
            continue
        if len(r) == 6:
            m, shown = method[name], shown + 1
            group.same([numbers(c)[0] for c in r[2:6]], [numbers(m[i])[0] for i in (2, 3, 4, 5)], name)
        elif len(r) == 3:
            compared += 1
            for cell, what in ((r[1], "цель к сроку"), (r[2], "поздние записи")):
                key = (name, what)
                known = chosen.get(key) or others.get(key)
                if known:
                    group.same(numbers(cell), known, f"против {name}, {what}")
                    group.same("*" in cell, key in chosen, f"против {name}, {what}, звёздочка")
    group.same((shown, compared), (10, 9), "строк в таблицах описания")
    group.close()
    group, shares, pairs = Tally("описание статьи 6: таблицы против RESULTS109"), policies(109), 0
    source = {r[0]: r for r in rows(text("article6/policy109/RESULTS109.md")) if len(r) == 8 and r[1] == "цель к сроку"}
    for r in rows(six):
        if len(r) == 4 and r[0] in source:
            s, pairs = source[r[0]], pairs + 1
            group.same(numbers(r[1]), numbers(s[2]) + numbers(s[3]), r[0] + ", цель")
            group.same(numbers(r[2]), numbers(s[6]) + numbers(s[7]), r[0] + ", норматив")
            group.same(numbers(r[3]), numbers(shares[r[0]][5]), r[0] + ", поздние записи")
    group.same(pairs, 7, "сравнений в описании")
    group.close()
    group, shares, shown, pairs = Tally("описание статьи 6: таблицы против RESULTS111"), policies(111), 0, 0
    source = {r[1].replace("политика ", ""): r for r in rows(text("article6/policy111/RESULTS111.md")) if len(r) == 11}
    for r in rows(six):
        if len(r) == 6 and r[0].split(",")[0] in shares:
            s, shown = shares[r[0].split(",")[0]], shown + 1
            group.same([numbers(c)[0] for c in r[1:6]], [numbers(s[i])[0] for i in (1, 3, 4, 6, 7)], r[0])
        elif len(r) == 6 and r[0] in source:
            s, pairs = source[r[0]], pairs + 1
            for column, (gap, interval) in ((1, (2, 3)), (3, (5, 6)), (4, (7, 8))):
                group.same(numbers(r[column]), numbers(s[gap]) + numbers(s[interval]), f"{r[0]}, столбец {column + 1}")
            group.same(numbers(r[5]), numbers(s[9]), r[0] + ", поздние записи")
            settled = (s[4].startswith("меньше") or numbers(s[4])[0] < 0.05) and numbers(s[3])[1] < 0
            group.same(r[2], f"у {r[0][0]} меньше" if settled else "не установлено", r[0] + ", критерий")
    group.same((shown, pairs), (8, 8), "строк в таблицах описания")
    group.close()
    for title, source, names in (("5", five, ("article5/exec108/RESULTS108.md", "article5/exec108/TABLES108.md")),
                                 ("6", six, ("article6/policy109/RESULTS109.md", "article6/policy109/FREEZE109.md", "article6/policy111/RESULTS111.md"))):
        group, known = Tally(f"описание статьи {title}: дробные числа текста встречаются в итогах"), "\n".join(map(text, names))
        for number in prose(source):
            if number not in OWN:
                group.same(re.search(r"(?<![\d,.−+])[−+]?" + re.escape(number.lstrip("+")) + r"(?![\d,])", known) is not None, True, number)
        group.close()
    if not ROOT.exists():
        report(False, "нет README.md в корне копии, в разреженную копию добавьте путь /README.md")
        phrases()
        return
    paragraph = dict(re.findall(r"^### Статья (\d)\n\n(.*?)(?=\n#)", ROOT.read_text(encoding="utf-8"), re.M | re.S))
    group, late = Tally("корневой README: разделы статей 5 и 6"), lambda name: numbers(method[name][5])[0]
    goal = {name: numbers(r[2])[0] for name, r in method.items()}
    split = {r[0]: {"plain": numbers(r[3])[0], "ground": numbers(r[9])[0]} for r in rows(text("article5/exec108/TABLES108.md"))
             if len(r) == 10 and r[0].startswith("подозрение")}
    want = [720, 1440, goal["none"], 720, goal["plain"], goal["ground"], 40207, late("none"), late("plain"), late("ground")]
    want += [split[state][name] for state in ("подозрение снято", "подозрение не снято") for name in ("ground", "plain")]
    want += [goal["retry"], late("retry"), 720 - goal["ground"], numbers(method["ground"][3])[0]]
    group.same(numbers(paragraph["5"].replace("\n", " ")), want, "статья 5")
    first, second, counter = policies(109), policies(111), "прямое правило со счётчиком опоздавших"
    three = ("без изменений", counter, "полный метод")
    group.same(numbers(first[three[0]][3])[0], 0, "статья 6, первый опыт без смен: норма не нарушена")
    want = [0.1] + [numbers(first[n][i])[0] for i in (1, 3, 5) for n in three[i == 3:]]
    pace = {r[0]: numbers(r[1]) for r in rows(text("article6/policy109/RESULTS109.md")) if len(r) == 7 and " / " in r[1]}
    want += [pace[n][i] for i in (0, 1) for n in (("полный метод", counter), (counter, "полный метод"))[i]]
    soon, later, broken, late, last = ({n: numbers(r[i])[0] for n, r in second.items()} for i in (1, 3, 4, 6, 7))
    base, kept = "контроль", [broken[n] for n in "1234567"]
    want += [1, 7, 4, 7, broken[base], 1, 7, min(kept), max(kept)]
    want += [soon[base], 4, soon["4"], 2, 3, soon["2"], soon["3"], 6, 7, soon["6"], soon["7"], 5, soon["5"]]
    want += [4, 2, later["4"], later["2"], 5, 6, 7, later["5"], later["6"], later["7"], 4, late["4"], last["4"], late[base]]
    group.same(numbers(paragraph["6"].replace("\n", " ")), want, "статья 6")
    group.same((max(late, key=late.get), max(last, key=last.get), last[base]), ("4", "4", late[base]), "статья 6, опоздавшие записи")
    group.close()
    phrases()


def main() -> int:
    commands = {"files": files, "order": order, "tables": tables, "docs": docs}
    wanted = sys.argv[1:] or ["all"]
    if len(wanted) != 1 or wanted[0] not in (*commands, "all"):
        print(__doc__)
        return 2
    if git("cat-file", "-e", REVISION + "^{commit}").returncode:
        print(f"В этой копии нет ревизии {REVISION}. Сначала выполните:\n    git fetch origin claude/validation-20261222", file=sys.stderr)
        return 2
    for name, action in commands.items():
        if wanted[0] in (name, "all"):
            action()
    print(f"\nПроверок {passed + failed}, расхождений {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
