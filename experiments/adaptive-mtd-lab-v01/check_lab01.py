#!/usr/bin/env python3
"""Проверка первой лабораторной без запуска стенда.

    python3 check_lab01.py files        контрольные суммы, протокол и план
    python3 check_lab01.py early        пересчёт пилота и ранней серии из 90 испытаний
    python3 check_lab01.py pairs        D, C и интервалы по таблице пар pairs.csv
    python3 check_lab01.py indicators   числа статьи 1 против файлов с результатами
    python3 check_lab01.py archive      пересчёт 240 испытаний основной серии по архиву журналов
    python3 check_lab01.py all          всё перечисленное

Архив основной серии (8,6 МБ) в эту папку не входит. Команда archive берёт его из истории git;
если нужного коммита в копии нет, ключ --fetch его скачивает; ключ --archive указывает готовый
файл. Рабочая копия не меняется: пересчёт идёт во временной папке. Код завершения 0, если
расхождений нет, и 1, если они есть. Нужен Python 3.12, сторонних библиотек нет.

Для того, кто правит лабораторную: ключ --write у files и indicators обновляет SHA256SUMS.txt
и results/INDICATORS.md.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

LAB = Path(__file__).resolve().parent
RESULTS = LAB / "results"
SERIES = RESULTS / "main_51331828409"
SUMS = LAB / "SHA256SUMS.txt"
ARCHIVE_COMMIT = "e6990f2b775cc8463b4349a0dabbd1973ac1c02d"
ARCHIVE_PATH = "analyses/claude_validation/article1/evidence/main_51331828409/evidence.zip"
ARCHIVE_BYTES, ARCHIVE_FILES = 8637036, 4496
ARCHIVE_SHA256 = "4f457de2ed605d7a9b6d9cf3b48e46af0390e300c07641d663edf3f98d6cc255"
PLAN_SHA256 = "ba9bc9181b681ee03763052e89003fc9dfe22b78bb6f28b34515aadc20f89f35"
STRATEGIES = ("cached_ip", "refresh_after_failure", "resolve_each_request", "gateway")
EARLY_SOURCE = "results/agent_cached_*.csv, agent_adaptive_*.csv, legit_*.csv, mutations.csv, run_manifest.csv"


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


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def read_csv(path: Path) -> list:
    with open(path, encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# ------------------------------------------------------------------ files

def listed_files() -> list:
    """Всё, кроме описаний README.md, порождаемого INDICATORS.md и самого списка."""
    out = []
    for path in sorted(LAB.rglob("*")):
        rel = path.relative_to(LAB)
        if (not path.is_file() or "__pycache__" in rel.parts or path.name in ("README.md", "INDICATORS.md", ".gitkeep")
                or path == SUMS):
            continue
        out.append(rel.as_posix())
    return sorted(out)


def files(report: Report, write: bool = False) -> None:
    if write:
        lines = ["%s  %s" % (sha256((LAB / name).read_bytes()), name) for name in listed_files()]
        SUMS.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
        print("записан SHA256SUMS.txt, файлов: %d" % len(lines))
    stored = dict(reversed(line.split("  ", 1)) for line in SUMS.read_text(encoding="utf-8").splitlines())
    missing = [name for name in stored if not (LAB / name).is_file()]
    differ, ends = [], []
    for name, want in stored.items():
        if name in missing:
            continue
        data = (LAB / name).read_bytes()
        if sha256(data) != want:
            (ends if sha256(data.replace(b"\r\n", b"\n")) == want else differ).append(name)
    extra = sorted(set(listed_files()) - set(stored))
    report.check(not (missing or differ or ends or extra), "контрольные суммы SHA256SUMS.txt, файлов %d" % len(stored),
                 "нет %s; изменены %s; другие концы строк %s; не перечислены %s" % (missing[:5], differ[:5], ends[:5], extra[:5]))
    executed = read_json(LAB / "main_series" / "EXECUTED.json")
    same = [row["here"] for row in executed["files"]
            if (LAB / row["here"]).is_file() and sha256((LAB / row["here"]).read_bytes()) == row["sha256"]]
    report.check(len(same) == len(executed["files"]) == 11, "файлы, исполнившие основную серию (ревизия %s): совпали %d из %d" % (
        executed["executed_revision"][:10], len(same), len(executed["files"])))
    plan = load(LAB / "article1_final_plan.py", "article1_final_plan")
    protocol = plan.load_protocol(LAB / "ARTICLE1_FINAL_PROTOCOL.json")
    rows = plan.make_plan(protocol)
    plan.validate_plan(rows, protocol)
    report.check(sha256(plan.encode_plan(rows)) == PLAN_SHA256, "протокол и план: %d блоков, %d испытаний, сумма плана %s…" % (
        protocol["blocks"], len(rows), PLAN_SHA256[:12]))


# ------------------------------------------------------------------ early

def pilot() -> dict:
    """Два испытания 3 октября 2026 года. Время смены не записано, граница: первый отказ."""
    out = {}
    for name in ("cached", "adaptive"):
        rows = read_csv(RESULTS / ("agent_%s.csv" % name))
        ok = [row["ok"] == "1" for row in rows]
        first = ok.index(False)
        mean = lambda part: sum(part) / len(part) if part else None  # noqa: E731
        after = [(row["ok"] == "1", float(row["latency_ms"])) for row in rows[first:]]
        out[name] = {"before": first, "before_ok": sum(ok[:first]), "after": len(ok) - first, "after_ok": sum(ok[first:]),
                     "after_failed": len(ok) - first - sum(ok[first:]), "after_share_pct": 100 * sum(ok[first:]) / (len(ok) - first),
                     "addresses": len({row["ip"] for row in rows}), "renewals": int(rows[-1].get("re_resolves", 0)),
                     "failed_mean_ms": mean([ms for good, ms in after if not good]), "after_ok_mean_ms": mean([ms for good, ms in after if good])}
    return out


def early_values() -> dict:
    out = {row["scenario"]: {k: float(v) for k, v in row.items() if k != "scenario" and v != ""}
           for row in read_csv(RESULTS / "summary_scenarios.csv")}
    runs = read_csv(RESULTS / "summary_runs.csv")
    for name, cell in out.items():
        rows = [row for row in runs if row["scenario"] == name]
        total = lambda key: sum(int(row[key]) for row in rows)  # noqa: E731
        cell.update(before=total("pre_attempts"), before_ok=total("pre_successes"), after=total("post_attempts"), after_ok=total("post_successes"),
                    runs_49_of_50=sum((row["post_successes"], row["post_attempts"]) == ("49", "50") for row in rows),
                    runs_49_of_49=sum((row["post_successes"], row["post_attempts"]) == ("49", "49") for row in rows))
    return out


def early(report: Report) -> None:
    summaries = ("summary_runs.csv", "summary_scenarios.csv")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "lab"
        (root / "scripts").mkdir(parents=True)
        (root / "results").mkdir()
        shutil.copyfile(LAB / "scripts" / "analyze_repeated_trials.py", root / "scripts" / "analyze_repeated_trials.py")
        sources = [p for p in sorted(RESULTS.glob("*.csv")) if p.name not in summaries]
        for path in sources:
            shutil.copyfile(path, root / "results" / path.name)
        env = dict(os.environ, MUTATE_AFTER_FILTER="5", EXPECTED_TRIALS="60", PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1")
        done = subprocess.run([sys.executable, "-B", str(root / "scripts" / "analyze_repeated_trials.py")],
                              env=env, capture_output=True, check=False)
        report.check(done.returncode == 0, "ранняя серия: программа пересчёта закончила работу, исходных файлов %d" % len(sources),
                     done.stderr.decode("utf-8", "replace")[-300:])
        for name in summaries:
            made = root / "results" / name
            report.check(made.is_file() and made.read_bytes() == (RESULTS / name).read_bytes(),
                         "ранняя серия: results/%s получена заново побайтно" % name)
    published = RESULTS / "published" / "20261003-repeat30" / "summary_scenarios.csv"
    report.check(published.read_bytes().replace(b"\r\n", b"\n") == (RESULTS / "summary_scenarios.csv").read_bytes().replace(b"\r\n", b"\n"),
                 "опубликованная копия сводки равна ей с точностью до концов строк")
    runs = read_csv(RESULTS / "summary_runs.csv")
    report.check(len(runs) == 90 and {sum(r["scenario"] == s for r in runs) for s in ("cached", "adaptive", "legit")} == {30},
                 "ранняя серия: 90 испытаний, по 30 на каждый из трёх видов")
    p = pilot()
    found = [p[k]["before"] + p[k]["after"] for k in ("cached", "adaptive")] + [p[k]["after_ok"] for k in ("cached", "adaptive")]
    report.check(found == [50, 60, 0, 36] and [p[k]["addresses"] for k in ("cached", "adaptive")] == [1, 2],
                 "пилот: обращений %d и %d, успешных после смены %d и %d" % tuple(found), "ожидались 50 и 60, 0 и 36")


# ------------------------------------------------------------------ pairs

def pairs(report: Report) -> None:
    """Свой расчёт D, C и интервалов: только таблица пар и стандартный генератор, без программ серии."""
    rows = read_csv(SERIES / "pairs.csv")
    table = read_json(SERIES / "tables.json")
    by = {(int(r["block"]), r["strategy"]): r for r in rows}
    blocks = sorted({b for b, _ in by})
    report.check(len(rows) == len(by) == 120 and len(blocks) == 30, "таблица пар: %d пар, %d блоков" % (len(rows), len(blocks)))
    diff = {s: [int(by[b, s]["probe_served_static"]) - int(by[b, s]["probe_served_switch"]) for b in blocks] for s in STRATEGIES}
    diff["C"] = [x - y for x, y in zip(diff["cached_ip"], diff["refresh_after_failure"])]
    rng = random.Random(table["bootstrap"]["seed"])
    sums = {name: [] for name in diff}
    for _ in range(table["bootstrap"]["replicates"]):
        chosen = [rng.randrange(len(blocks)) for _ in blocks]
        for name, values in diff.items():
            sums[name].append(sum(values[i] for i in chosen))
    low, high = table["bootstrap"]["ranks"]
    whole = 40 * len(blocks)
    for name, values in diff.items():
        ordered = sorted(sums[name])
        mine = (sum(values), sum(values) / whole, [ordered[low - 1] / whole, ordered[high - 1] / whole])
        cell = table["C"] if name == "C" else table["ways"][name]
        stored = (cell["numerator"], cell["C"], cell["interval"]) if name == "C" else (cell["D_numerator"], cell["D"], cell["D_interval"])
        report.check(mine == stored, "%s = %d из %d = %.4f, интервал [%.4f; %.4f]" % (
            "C" if name == "C" else "D при " + name, mine[0], whole, mine[1], *mine[2]), str(stored))
    for role, name in (("probe", "исследуемый"), ("legit", "штатный")):
        static = sum(int(r[role + "_served_static"]) for r in rows)
        lost = [40 - int(r[role + "_served_switch"]) for r in rows]
        skipped = sum(int(r[role + "_skipped"]) for r in rows)
        answer = sum(int(r[role + "_no_answer"]) for r in rows)
        ways = [table["ways"][s][role] for s in STRATEGIES]
        report.check(static == 4800 and sum(lost) == answer + skipped == sum(w["lost"] for w in ways) and skipped == sum(w["skipped"] for w in ways),
                     "%s клиент: без смены потерь 0 из 4800, при смене %d, из них пропусков запуска %d, испытаний с потерями %d из 120" % (
                         name, sum(lost), skipped, sum(x > 0 for x in lost)))


# ------------------------------------------------------------------ indicators

def lookup(tree, key: str):
    """Путь через точку: словари по имени, списки по номеру с нуля."""
    for part in key.split("."):
        tree = tree[int(part)] if isinstance(tree, list) else tree[part]
    return tree


def shown(value, pattern: str) -> str:
    """Значение с тем числом знаков после запятой, с каким оно стоит в статье."""
    if isinstance(value, str):
        return value
    digits = len(pattern.partition(".")[2])
    return "%.*f" % (digits, value)


def russian(text: str) -> str:
    whole, _, rest = text.partition(".")
    if whole.lstrip("-").isdigit() and len(whole.lstrip("-")) > 4:
        whole = "{:,}".format(int(whole)).replace(",", "\u00a0")
    return whole + ("," + rest if rest else "")


def all_values() -> dict:
    return {"pilot": pilot(), "early": early_values(), "main": read_json(SERIES / "tables.json")}


def indicators_text(book: dict) -> str:
    out = ["# Показатели статьи 1 и откуда они взяты", "",
           "Файл порождён командой `python3 check_lab01.py indicators --write` по списку `indicators.json`. Руками его не правят.",
           "Номера таблиц и разделов даны по %s. Сама рукопись в репозитории не лежит." % book["edition"],
           "Команда `python3 check_lab01.py indicators` сверяет каждое число с файлом результата с той же точностью, что в статье.",
           "Столбец «Программа» называет, где величина считается. Все числа основной серии собирает в `tables.json` программа",
           "`main_series/analysis/tables.py`, ключ относится к этому файлу. Если число стоит в статье несколько раз, указано одно место.", "",
           "Слова объяснены в начале `main_51331828409/TABLES.md`. Отказ здесь означает неудачное обращение клиента, технический отказ",
           "означает сбой программы или стенда, из-за которого испытание не состоялось. Программы `metrics.py`, `transitions.py`,",
           "`pairs120.py` и `tables.py` лежат в `main_series/analysis/`, `a1exec.py` в `main_series/executor/`,",
           "`analyze_repeated_trials.py` в `scripts/`, `check_lab01.py` в корне лабораторной.", ""]
    for group in book["groups"]:
        out += ["## " + group["title"], "", "Исходный набор: %s." % group["source"], "Результат: %s." % group["result"], "",
                "| Показатель | Где в статье | Значение | Программа | Ключ результата |", "|---|---|---|---|---|"]
        for row in group["rows"]:
            out.append("| %s | %s | %s | %s | %s |" % (
                row["name"], row["where"], "; ".join(russian(v) for _, v in row["values"]), "`%s`" % row["program"],
                ", ".join("`%s`" % key.split(".", 1)[1] for key, _ in row["values"])))
        out.append("")
    return "\n".join(out)


def indicators(report: Report, write: bool = False) -> None:
    book = read_json(RESULTS / "indicators.json")
    values = all_values()
    count = 0
    for group in book["groups"]:
        wrong = []
        for row in group["rows"]:
            for key, text in row["values"]:
                count += 1
                try:
                    found = shown(lookup(values, key), text)
                except (KeyError, IndexError, TypeError) as exc:
                    found = "нет ключа (%s)" % exc
                if found != text:
                    wrong.append("%s (%s): в статье %s, в результате %s" % (row["name"], key, text, found))
        report.check(not wrong, "%s: чисел %d" % (group["title"], sum(len(r["values"]) for r in group["rows"])), "; ".join(wrong[:5]))
    text = indicators_text(book)
    path = RESULTS / "INDICATORS.md"
    if write:
        path.write_bytes(text.encode("utf-8"))
        print("записан results/INDICATORS.md, чисел: %d" % count)
    report.check(path.is_file() and path.read_bytes().replace(b"\r\n", b"\n") == text.encode("utf-8"), "results/INDICATORS.md соответствует indicators.json")


# ------------------------------------------------------------------ archive

def git(*args, network: bool = False) -> tuple:
    """Код завершения, вывод и текст ошибки; если git не установлен, код 127.

    Лёгкая копия (--filter=blob:none) сама докачивает недостающее. Без network это запрещено."""
    env = dict(os.environ, GIT_NO_LAZY_FETCH="0" if network else "1")
    try:
        done = subprocess.run(["git", "-C", str(LAB), *args], capture_output=True, check=False, env=env)
    except FileNotFoundError:
        return 127, b"", "git не найден"
    return done.returncode, done.stdout, done.stderr.decode("utf-8", "replace").strip()


def archive_from_git(fetch: bool):
    """Архив из истории git. Коммит скачивается, только если его здесь нет и задан ключ --fetch."""
    name = "%s:%s" % (ARCHIVE_COMMIT, ARCHIVE_PATH)
    code, data, _ = git("cat-file", "blob", name)
    if code and fetch:
        code, _, problem = git("fetch", "--depth=1", "origin", ARCHIVE_COMMIT, network=True)
        if code:
            print("            git fetch: " + problem[-300:])
        code, data, _ = git("cat-file", "blob", name, network=True)
    return None if code else data


def archive(report: Report, path=None, fetch: bool = False, optional: bool = False) -> None:
    if path and not Path(path).is_file():
        report.check(False, "файла %s нет" % path)
        return
    data = Path(path).read_bytes() if path else archive_from_git(fetch)
    if data is None:
        text = "архива основной серии нет в этой копии. Повторите с ключом --fetch или укажите файл ключом --archive"
        if optional:
            print("ПРОПУЩЕНО   " + text)
        else:
            report.check(False, text)
        return
    if not report.check((len(data), sha256(data)) == (ARCHIVE_BYTES, ARCHIVE_SHA256), "архив: %d байт, SHA-256 %s…" % (len(data), sha256(data)[:12])):
        return
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "evidence.zip"
        target.write_bytes(data)
        root = Path(tmp) / "evidence"
        with zipfile.ZipFile(target) as packed:
            names = packed.namelist()
            unsafe = [n for n in names if n.startswith(("/", "\\")) or ":" in n or ".." in n.replace("\\", "/").split("/")]
            if not report.check(len(names) == ARCHIVE_FILES and not unsafe, "архив: файлов %d, небезопасных имён %d" % (len(names), len(unsafe))):
                return
            packed.extractall(root)
        main = root / "main"
        snapshot = read_json(root / "source_snapshot.json")
        executed = read_json(LAB / "main_series" / "EXECUTED.json")
        report.check({r["executed_as"]: r["sha256"] for r in executed["files"]} == snapshot["files"]
                     and snapshot["combined_sha256"] == executed["snapshot_combined_sha256"], "список исполненных файлов равен снимку внутри архива")
        report.check((main / "protocol.json").read_bytes() == (LAB / "ARTICLE1_FINAL_PROTOCOL.json").read_bytes()
                     and sha256((main / "plan.json").read_bytes()) == PLAN_SHA256, "протокол и план внутри архива равны замороженным")
        sums = read_json(main / "SHA256SUMS.json")
        wrong = [name for name, want in sums.items() if sha256((main / name).read_bytes()) != want]
        report.check(len(sums) == 3364 and not wrong, "контрольные суммы журналов: %d из %d" % (len(sums) - len(wrong), len(sums)))
        for folder in ("executor", "analysis", "crosscheck"):
            sys.path.insert(0, str(LAB / "main_series" / folder))
        import a1exec
        import compare_blind
        import metrics
        import recount_blind
        import tables
        verdict = a1exec.verify_series(main)
        report.check(verdict == read_json(main / "verify.json") and verdict["verdict"] == "pass" and not verdict["problems"] and not verdict["warnings"],
                     "проверка целостности повторена: исполнено %d, нарушений %d, предупреждений %d" % (
                         verdict["executed"], len(verdict["problems"]), len(verdict["warnings"])))
        result = metrics.analyse(main)
        report.check(json.dumps(result, ensure_ascii=False, indent=2) + "\n" == (main / "metrics.json").read_text(encoding="utf-8")
                     and metrics.to_markdown(result) == (main / "metrics.md").read_text(encoding="utf-8"),
                     "L, D, C и интервалы получены заново побайтно (metrics.json, metrics.md)")
        for name, text in tables.texts(main).items():
            report.check(text.encode("utf-8") == (SERIES / name).read_bytes(), "results/main_51331828409/%s получен заново побайтно" % name)
        second, _, _, problems = recount_blind.count(main)
        compared = compare_blind.compare(second, *compare_blind.load_ours())
        report.check(not problems and not compared.wrong, "второй пересчёт другой программой: сравнений %d, расхождений %d" % (
            compared.number, len(compared.wrong)), "; ".join((problems + compared.wrong)[:5]))


def attempt(report: Report, name: str, call, *args, **options) -> None:
    """Испорченный или пропавший файл даёт расхождение и не мешает остальным частям проверки."""
    try:
        call(report, *args, **options)
    except Exception as exc:  # noqa: BLE001
        report.check(False, "%s: проверка прервана" % name, "%s: %s" % (type(exc).__name__, exc))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=("files", "early", "pairs", "indicators", "archive", "all"))
    parser.add_argument("--archive", metavar="ФАЙЛ", help="готовый evidence.zip")
    parser.add_argument("--fetch", action="store_true", help="скачать коммит с архивом из удалённого репозитория")
    parser.add_argument("--write", action="store_true", help="обновить SHA256SUMS.txt (files) или INDICATORS.md (indicators)")
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    args = parser.parse_args(argv)
    report = Report()
    if args.what in ("files", "all"):
        attempt(report, "files", files, args.write and args.what == "files")
    if args.what in ("early", "all"):
        attempt(report, "early", early)
    if args.what in ("pairs", "all"):
        attempt(report, "pairs", pairs)
    if args.what in ("indicators", "all"):
        attempt(report, "indicators", indicators, args.write and args.what == "indicators")
    if args.what in ("archive", "all"):
        attempt(report, "archive", archive, args.archive, args.fetch, optional=args.what == "all" and not (args.archive or args.fetch))
    print("Итог: совпало %d, расхождений %d" % (report.good, report.wrong))
    return 1 if report.wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
