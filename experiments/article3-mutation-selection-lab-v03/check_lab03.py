#!/usr/bin/env python3
"""Проверка третьей лабораторной без запуска стенда.

    python3 check_lab03.py files        контрольные суммы
    python3 check_lab03.py plans        планы и предсказания choice106 и place110, построенные заново
    python3 check_lab03.py model        расчёт обоих опытов по их проверочным планам рядом с измеренным
    python3 check_lab03.py r04          прежняя серия r04: архивы записей и пересчёт пар
    python3 check_lab03.py indicators   числа статьи 3 против файлов с результатами
    python3 check_lab03.py all          всё перечисленное

Код завершения 0, если расхождений нет, и 1, если они есть. Пропущенное на код не влияет, программа пишет о нём
отдельно: код 0 с пропуском ещё не полная сверка. Нужен Python 3.12, сторонних библиотек нет. Рабочая копия не
меняется, новые файлы пишутся во временную папку.

Для того, кто правит лабораторную: ключ --write у files и indicators обновляет SHA256SUMS.txt и INDICATORS.md.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

LAB = Path(__file__).resolve().parent
SUMS = LAB / "SHA256SUMS.txt"
SOURCE = "91f0ea105ec20a5fa9e6cd07027a6f2f197493b1"               # ревизия проверочной ветки, откуда взяты обе папки
COMMON = f"https://github.com/jjjeanmax/adaptive-mutation/blob/{SOURCE}/analyses/claude_validation/common/"
COMMIT = {"choice106": "d452184a932efe57b76653041d17c177414e6970", "place110": "35a44dd723d2a349f121aa2eef06217a4f95dc59"}
# README.md опыта choice106 дополнен итогами после закрепления; сумма нынешнего файла
LATER = {"choice106/README.md": "e9f4ac4b3c3e30b8e365f865ef0875c79aecc1bba79ac73050e467b09c121946"}
MAIN = LAB / "results/r04/ci_42402502702/attempt_1"
ARMS = LAB / "results/r04/ci_42482307360"
SERIES = [(MAIN, "main_eps0", (43, 0, 140))] + [(ARMS / f"attempt_1_{a}", f"main_{a}", n) for a, n in
          (("eps0.10", (42, 3, 140)), ("eps0.25", (36, 6, 143)), ("rho0.50", (29, 0, 142)), ("q0doubt0.50", (39, 0, 139)))]
GOOD, BAD, SKIPPED = [], [], []


def check(condition, text, detail=""):
    (GOOD if condition else BAD).append(text)
    print(("ОК          " if condition else "РАСХОЖДЕНИЕ ") + text + (f": {detail}" if detail and not condition else ""))


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def pairs(path):
    return [line.split("  ", 1) for line in path.read_text(encoding="utf-8").splitlines() if re.match(r"[0-9a-f]{64}  ", line)]


def files(write=False):
    own = sorted(p.relative_to(LAB).as_posix() for d in COMMIT for p in (LAB / d).rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    own += ["check_lab03.py", "indicators.json"]
    if write:
        SUMS.write_text("".join(f"{sha(LAB / n)}  {n}\n" for n in own), encoding="utf-8", newline="\n")
    listed = {n: h for h, n in pairs(SUMS)}
    wrong = [n for n in listed if not (LAB / n).is_file() or sha(LAB / n) != listed[n]]
    check(not wrong and sorted(listed) == sorted(own), f"SHA256SUMS.txt: {len(listed)} файлов", str(wrong or sorted(set(own) ^ set(listed))))
    for d in COMMIT:
        rows = [(h, n) for h, n in pairs(LAB / d / "SHA256.txt") if not n.startswith("не опубликован")]
        wrong = [n for h, n in rows if f"{d}/{n}" not in LATER and sha(LAB / d / n) != h]
        kept = [n for n in LATER if n.startswith(d)]
        check(not wrong and all(sha(LAB / n) == LATER[n] for n in kept),
              f"{d}/SHA256.txt: {len(rows) - len(kept)} из {len(rows)} файлов как при закреплении" + (", README.md дополнен позже" if kept else ""), str(wrong))
    check(sha(LAB / "choice106/rules106.py") == sha(LAB / "place110/rules106.py"), "правила выбора в обоих опытах побайтно одни и те же")
    run = subprocess.run([sys.executable, "-B", str(LAB / "restore_evidence.py"), "--check-only"], capture_output=True)
    check(run.returncode == 0, "архив записей r03 из 12 частей", run.stderr.decode("utf-8", "replace")[-300:])


def plans():
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)

        def made(d, name, *arguments):
            run = subprocess.run([sys.executable, "-B", "-X", "utf8", *arguments, str(folder / name)], cwd=LAB / d, capture_output=True)
            return sha(folder / name) if run.returncode == 0 else run.stderr.decode("utf-8", "replace")[-300:]
        for d, number, parts in (("choice106", 106, ("pilot", "train")), ("place110", 110, ("pilot", "test"))):
            said = dict((m[0], m[1]) for m in re.findall(r"\| ([^|]+?) \| `([0-9a-f]{64})` \|", (LAB / d / f"SERIES{number}.md").read_text(encoding="utf-8")))
            words = {"pilot": "план пробной части", "train": "план обучающей части", "test": "план проверочной части"}
            for part in parts:
                got = made(d, f"{number}{part}.json", f"prepare{number}.py", "plan", COMMIT[d], part)
                check(got == said[words[part]], f"{d}: {words[part]}, сумма как в SERIES{number}.md", got)
        got = made("place110", "forecast.json", "predict110.py", "blocks", str(folder / "110test.json"))
        check(got == said["предсказание проверочной части"], "place110: предсказание каждого запуска, сумма как в SERIES110.md", got)
    for d, number in (("choice106", 106), ("place110", 110)):
        run = subprocess.run([sys.executable, "-B", "-X", "utf8", f"predict{number}.py"], cwd=LAB / d, capture_output=True)
        new = json.loads(run.stdout) if run.returncode == 0 else {}
        old = json.loads((LAB / d / f"predictions{number}.json").read_text(encoding="utf-8"))
        if d == "choice106" and new:                              # r1, r2, r3 без закрытого файла не считаются
            old["rules"] = {r: v for r, v in old["rules"].items() if r not in ("r1", "r2", "r3")}
            old.pop("extra_sha256"), new.pop("extra_sha256")
        check(new == old, f"{d}: predictions{number}.json построен заново" + (f", {len(old['rules'])} правила; r1, r2, r3 не считались" if number == 106 else ""))


def count(d):
    """Сколько целей к сроку даёт расчётная модель на проверочном плане; вызывается отдельным процессом."""
    sys.path.insert(0, str(LAB / d))
    out = {}
    if d == "choice106":
        import plan106
        import predict106 as p
        import prepare106
        environments, repeats, _, _ = prepare106.PARTS["test"]
        samples = [p.respond(b) for b in plan106.blocks(f"{COMMIT[d]}-test", environments, repeats)]
        for rule in p.CONSTANT + p.DIRECT + ("lot",):
            out[rule] = sum(s["reached"][p.label(p.choose(rule, s["view"], None))] for s in samples)
    else:
        import predict110 as p
        import prepare110
        for s in map(p.respond, prepare110.plan(COMMIT[d], "test")["blocks"]):
            for rule, action in s["actions"].items():
                goal = s["out"][action]["goal"]
                out[rule] = out.get(rule, 0) + (goal is not None and goal <= s["when"] + 1000)
    print(json.dumps(out))


def model():
    for d, number, blocks in (("choice106", 106, 1152), ("place110", 110, 576)):
        run = subprocess.run([sys.executable, "-B", "-X", "utf8", str(LAB / "check_lab03.py"), "_count", d], capture_output=True)
        new = json.loads(run.stdout) if run.returncode == 0 else {}
        text = (LAB / d / f"RESULTS{number}.md").read_text(encoding="utf-8")
        text = text[text.index("## 3. Все политики"):] if number == 110 else text[text.index("## 4. Задержка"):]
        seen = {}
        for m in re.findall(r"^\| `([^`]+)` \| (\d+) \|", text, re.M):
            seen.setdefault(m[0], int(m[1]))                      # первая таблица раздела: целей к сроку
        if number == 106:
            seen["lot"] = None                                    # измеренное число целей для lot в таблицах дано только долей
        print(f"{d}: целей к сроку из {blocks}, расчёт и измерено")
        for rule, n in new.items():
            print(f"    {rule:24}{n:6}{seen.get(rule) if seen.get(rule) is not None else 'нет числа':>12}")
        gaps = [abs(n - seen[r]) for r, n in new.items() if seen.get(r) is not None]
        check(gaps and max(gaps) <= 2, f"{d}: расчёт по открытым программам отличается от измеренного не больше чем на 2 цели, правил {len(gaps)}",
              run.stderr.decode("utf-8", "replace")[-300:] or str(gaps))


def r04():
    for folder, name, (first, second, both) in SERIES:
        said = {n: h for h, n in pairs(folder / "SHA256SUMS")}
        archive = next(folder.glob("*.zip"))
        with zipfile.ZipFile(archive) as z:
            inside = {n.removeprefix("./"): n for n in z.namelist() if not n.endswith("/")}
            wrong = [n for n, h in said.items() if n not in inside or hashlib.sha256(z.read(inside[n])).hexdigest() != h]
            summary = z.read(inside[f"{name}/summary.json"])
        extra = sorted(set(inside) - set(said) - {"SHA256SUMS"})     # файлы архива, которых нет в списке сумм
        check(not wrong and not extra, f"{name}: архив записей, сумма верна у {len(said) - len(wrong)} файлов из {len(inside) - ('SHA256SUMS' in inside)}",
              str((wrong + extra)[:3]))
        beside = (folder / name / "summary.json").read_bytes()
        check(beside.replace(b"\r\n", b"\n") == summary.replace(b"\r\n", b"\n"), f"{name}: summary.json рядом с архивом тот же, что внутри")
        rows = json.loads(summary)["rows"]
        hit = {(r["case"], r["block"], r["policy"]): r["relevant"] for r in rows}
        families = {(c, b) for c, b, _ in hit}
        values = [(hit[c, b, "PI_phase"], hit[c, b, "Prule"]) for c, b in families]
        known = [(x, y) for x, y in values if x is not None and y is not None]
        got = (sum(x and not y for x, y in known), sum(y and not x for x, y in known), len(known))
        check(got == (first, second, both), f"{name}: правило по фазе против прямого, {first} : {second} из {both} пар", str(got))
        if name == "main_eps0":
            check(tuned(rows) == (141, 0, 33, 58), "main_eps0: таблица действий по фазе, подобранная без проверяемого блока: 141 релевантное действие, 0 нерелевантных,"
                  " 33 непроверяемых, 58 отказов штатного клиента", str(tuned(rows)))


def tuned(rows):
    """Для каждого блока вид изменения по каждой фазе выбран по остальным блокам; исход взят из запусков PE и PS того же блока."""
    done = {(r["case"], r["block"], r["action"]): r for r in rows if r["policy"] in ("P0", "PE", "PS")}
    phase = {(r["case"], r["block"]): r["phase"] for r in rows if r["policy"] == "PI_phase"}
    out = [0, 0, 0, 0]
    for (case, block), q in phase.items():
        if q == "q0":                                             # штатная работа: таблица сохраняет конфигурацию
            continue
        score = {a: sum(done[c, b, a]["relevant"] is True for (c, b), x in phase.items() if x == q and b != block) for a in ("aE", "aS")}
        r = done[case, block, max(score, key=score.get)]
        out[{True: 0, False: 1, None: 2}[r["relevant"]]] += 1
        out[3] += r["legit_work_failures"]
    return tuple(out)


def plain(text):
    text = re.sub(r"(?<=\d)[ \u00a0\u2009\u202f](?=\d{3}(?!\d))", "", text.replace("\u2212", "-"))
    return re.sub(r"(?<=\d),(?=\d)", ".", text)


def outside(name):
    try:
        run = subprocess.run(["git", "show", f"{SOURCE}:analyses/claude_validation/common/{name}"], cwd=LAB, capture_output=True)
    except FileNotFoundError:                                         # git не установлен
        return None
    return run.stdout.decode("utf-8") if run.returncode == 0 else None


def found(row, texts):
    """Все значения стоят в названной строке названного раздела."""
    lines = texts[row["f"]].splitlines()
    start = next((i for i, x in enumerate(lines) if x.startswith(row["h"])), None)
    if start is None:
        return "нет раздела"
    head = None
    for x in lines[start + 1:]:
        if x.startswith("## "):
            break
        if row.get("c") and x.startswith("| ") and row["c"] in x and head is None:
            head = [c.strip(" `") for c in x.split("|")]
        if x.startswith(row["k"]):
            cell = x.split("|")[head.index(row["c"])] if row.get("c") else x
            missing = [v for v in row["v"] if not re.search(r"(?<![\d.])" + re.escape(plain(v)) + r"(?!\d|\.\d)", plain(cell))]
            return f"нет {missing}" if missing else ""
    return "нет строки"


def indicators(write=False):
    rows, texts = json.loads((LAB / "indicators.json").read_text(encoding="utf-8")), {}
    for name in sorted({r["f"] for r in rows}):
        texts[name] = outside("STAGES.md") if name == "STAGES" else (LAB / name).read_text(encoding="utf-8")
    told = {n for n, t in texts.items() if t is None}
    SKIPPED.extend(r["n"] for r in rows if r["f"] in told)
    used = [r for r in rows if r["f"] not in told]
    wrong = [f"{r['g']}: {r['n']}: {e}" for r in used if (e := found(r, texts))]
    check(not wrong, f"показателей {len(used)}, чисел {sum(len(r['v']) for r in used)}", "\n" + "\n".join(wrong))
    if told:
        print(f"ПРОПУЩЕНО   сверка неполная: показателей {len(used)} из {len(rows)}, чисел {sum(len(r['v']) for r in used)} из {sum(len(r['v']) for r in rows)};"
              f" файла STAGES.md из ревизии {SOURCE[:9]} получить не удалось")
    out, group = list(HEAD), None
    for r in rows:
        if r["g"] != group:
            group = r["g"]
            out += ["", f"## {group}", "", "| Показатель | Где в статье | Значения | Файл с результатом | Программа |", "|---|---|---|---|---|"]
        where = "STAGES.md" if r["f"] == "STAGES" else Path(r["f"]).name
        part = next((x for x in (texts[r["f"]] or "").splitlines() if x.startswith(r["h"])), r["h"]).lstrip("# ").split(" `")[0]
        program = r["s"] if " " in r["s"] else f"`{r['s']}`"
        out.append(f"| {r['n']} | {r['p']} | {'; '.join(r['v'])} | `{where}`, «{part}» | {program} |")
    table = LAB / "INDICATORS.md"
    if write:
        table.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    # без STAGES.md названия его разделов неизвестны, поэтому такие строки тогда не сравниваются
    made, kept = ([x for x in lines if not told or "| `STAGES.md`, " not in x] for lines in (out, table.read_text(encoding="utf-8").splitlines()))
    check(made == kept, "INDICATORS.md построен из indicators.json" + (", строки со STAGES.md не сверены" if told else ""))


HEAD = ["# Показатели статьи 3 и откуда они взяты", "",
        "Файл порождён командой `python3 check_lab03.py indicators --write` по списку `indicators.json`. Руками его не правят.",
        "Номера таблиц и разделов даны по редакции 0.18. Сама рукопись в репозитории не лежит.",
        "Команда `python3 check_lab03.py indicators` ищет каждое число в названной строке файла с результатом.", "",
        "Исходные наборы: план и записи запусков каждого опыта. Для choice106 и place110 они не выложены, выложены сводные таблицы.",
        "Для r04 записи лежат в архивах `results/r04/`. Программы choice106 и place110 лежат в одноимённых папках, `tools/` в корне лабораторной.",
        f"[STAGES.md]({COMMON}STAGES.md) и [stages.py]({COMMON}stages.py) лежат в проверочной ветке, ревизия `{SOURCE[:9]}`.", "",
        "Порядок чисел, если он не назван в самой строке. Разность везде считается как первое правило минус второе.", "",
        "- таблица 4: сколько пар проверяли; за правило по фазе; против него; разность; границы её интервала;",
        "- таблица 8: доля целей к сроку; границы 95-процентного интервала; поздних записей на блок; границы интервала; изменений на блок;",
        "- таблица 10: разность долей; границы интервала; блоков с разным действием; из них цель достигнута лишь при втором правиле; лишь при",
        "  первом; разность поздних записей на блок;",
        "- таблицы 11 и 11а: по одному числу на правило, порядок `none`, `by_last`, `by_outlet`, `by_phase`, `r3`, `address+path+key`;",
        "- таблица 13: блоков с разным действием; цель достигнута лишь при втором правиле; лишь при первом; разность долей; границы интервала;",
        "- таблица 15: целей к сроку; позже; не достигнута; поздних записей всего;",
        "- таблица 16: пар; целей к сроку без смены; со сменой; поздних штатных записей; всего штатных записей.", "",
        "Что делает каждое правило, сказано в README.md и в протоколах;",
        "устройство `r1`, `r2` и `r3` описывается отдельно. Число 42 из раздела 6.8 сверяется как сумма 35 и 7: в открытом",
        "файле напечатаны слагаемые."]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=("files", "plans", "model", "r04", "indicators", "all", "_count"))
    parser.add_argument("extra", nargs="?")
    parser.add_argument("--write", action="store_true")
    a = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if a.what == "_count":
        return count(a.extra)
    for name, call in (("files", files), ("plans", plans), ("model", model), ("r04", r04), ("indicators", indicators)):
        if a.what in (name, "all"):
            try:
                call(a.write) if name in ("files", "indicators") else call()
            except Exception as error:                                # испорченный или пропавший файл не останавливает остальные проверки
                check(False, f"{name}: проверка прервана", f"{type(error).__name__}: {error}")
    print(f"\nсошлось {len(GOOD)}, расхождений {len(BAD)}, пропущено показателей {len(SKIPPED)}" + (", сверка неполная" if SKIPPED else ""))
    return 1 if BAD else 0


if __name__ == "__main__":
    sys.exit(main())
