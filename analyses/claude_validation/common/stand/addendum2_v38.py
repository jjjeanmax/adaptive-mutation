"""Second addendum to the freeze of pilot 76 (before stage 2): the files of stand-v3.8 changed by the fixes of the
recheck of part 3, each with the sum of the first addendum (pilot76/addendum76.json, accepted by Codex in message 80)
and its new sum, the reason and the tests of each change; the new files; the import closure of the changed and new
files, obtained the way addendum_v38 (closure76.py) obtains it; the reference to list_sha256 of the main list and to
addendum_sha256 of the first addendum (neither changes); the limits of stage 2 of Codex messages 82 and 83 with the
count of the registered lines recomputed from the archive of the trial run of stage 1 in the branch; how stage 2 is
started; addendum2_sha256 by the rule of list_sha256.

    python -X utf8 -B addendum2_v38.py [--write | --check]
    (--write writes ../pilot76/addendum76_2.json and ../pilot76/ADDENDUM76_2.md; --check recomputes both, closure
     and counts included, and compares byte for byte; without an option the JSON is printed)

Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт.  Nothing of the stand is run: each
changed or new program is only imported, in a fresh interpreter (-I -B) with the audit hook of addendum_v38.DRIVER
(as closure76.py), which records the files opened and refuses any write, process and socket.  Git is not used.  The
archive of the trial run of stage 1 (pilot76_runs/stage1/trial_20261225/evidence.zip) is only read, with zipfile.
addendum_v38.py, addendum76.json and ADDENDUM76.md are not changed: the first addendum is an accepted record.

Entries.  Fields source, rev, path, sha256, bytes, group as in addendum76.json.  A changed file keeps the group it has
in the first addendum and names the entry it replaces (replaces: sha256 and bytes in addendum76.json); a new file has
replaces null.  addendum2_sha256 = SHA-256 of the UTF-8 string of the sorted lines '<sha256>  <source>:<path>\\n' of
all entries of this addendum (the rule of list_sha256 and of addendum_sha256; per group the same over its entries).
addendum76_2.json and ADDENDUM76_2.md are not entries.  Refused: a main list or a first addendum whose sums are not
the recorded ones; a listed change whose bytes equal the first addendum; an entry of the first addendum whose bytes
differ from it and which is not listed; a file of 3.8 (stand/*_v38*, tests/test_stand_v38*.py) in neither addendum;
an entry that is an entry of freeze76.json; a test named for a change that its file does not define.  For stage 2
the files of 3.8 are the entries of the first addendum, a changed one replaced by its entry here, and the new files
here; the results of stage 2 are reported with list_sha256, addendum_sha256 and addendum2_sha256.
Closure.  Roots: every Python entry of this addendum, and every root of the first addendum (of run time included)
whose recorded closure holds a changed file.  Classes of a file opened under the root of the repository: v38_2 (an
entry of this addendum with its bytes), v38 (an entry of the first addendum not replaced, with its bytes),
v38_differs (an entry of either whose bytes differ), frozen (an entry of freeze76.json with its bytes),
frozen_differs, other; closed iff none of the last three and no root failed.
Counts (Codex messages 82 and 83).  Per task of every block of the archive: the registered lines of its snapshot
observe (the input of the estimator at stage 2: the lines up to until_ns of line_clock) and those received before
800 ms from the block start signal clock_start (the cut of message 82), by group (A; B running; B completed: side of
the declare record, b_state of declare_block) and by the reference of the checker (diagnostic_reference of the
decision); the rule 'five lines: active' against that reference; the counts of message 82 compared.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import subprocess
import sys
import zipfile
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import addendum_v38 as A1  # noqa: E402  (DRIVER, child_env, list_sha, freeze_entries, PLAN_ARGS, the paths)
import plan_v38 as PL  # noqa: E402  (DECLARED_SEED)

COMMON, REPO, CV, PILOT = A1.COMMON, A1.REPO, A1.CV, A1.PILOT
FIRST = PILOT / "addendum76.json"
OUT_JSON = PILOT / "addendum76_2.json"
OUT_MD = PILOT / "ADDENDUM76_2.md"
EVIDENCE = A1.EVIDENCE
FIRST_SHA256 = "525f928859d1761dce7a61e9300466de6c6ed7408e736c43496b645a1e9542c4"   # accepted in Codex message 80
FIRST_FILES = 28
STAGE1 = COMMON / "pilot76_runs" / "stage1"
TRIAL_ZIP = STAGE1 / "trial_20261225" / "evidence.zip"
CUT_NS = 800 * 1_000_000          # the cut of Codex message 82: 800 ms from the block start signal clock_start
CODEX82 = {"A": 2, "B running": 5, "B completed": 6}    # lines per task before the cut, Codex message 82
GROUPS_NEW = {"addendum2_record": "the program of this addendum"}
T_D = "tests/test_stand_v38d.py"
T_C = "tests/test_stand_v38c.py"
CHANGES = {   # an entry of the first addendum (path under CV) -> the findings it serves, why, the tests
    "stand/evaluate_v38.py": {
        "findings": [1, 5],
        "why": "находка 1: `recount_run` передаёт `estimator_of_block` поле `run_kind` записи `run_start`; блок этапа 2 "
               "без моста (нет `estimator_declared`) допускается только при `run_kind` = test, иначе проблема блока "
               "«stage-2 run of kind <вид> without the bridge», `ok` false (правило `RULES['bridge']`); находка 5: в "
               "строке документации нижняя граница возраста — «>=», как в коде и README_v38.md",
        "tests": [T_D + "::OrderOfTheBlock38d.test_a_test_run_of_stage_2_without_the_bridge",
                  T_D + "::Stage2Binding38d.test_a_trial_or_main_run_of_stage_2_without_the_bridge"]},
    "tests/test_stand_v38d.py": {
        "findings": [1, 2, 3, 4],
        "why": "тесты находок 1–4: этап 2 без моста по виду прогона (модульный и на живой копии с `run_kind` main и "
               "trial); проверка стороны отклоняет прогон, чей `run_start` называет другой план; `go_sent` "
               "необъявленной задачи; повторённые журналы клиента и фона; гигиена новых файлов",
        "tests": [T_D + "::OrderOfTheBlock38d.test_a_test_run_of_stage_2_without_the_bridge",
                  T_D + "::Stage2Binding38d.test_a_trial_or_main_run_of_stage_2_without_the_bridge",
                  T_D + "::NegativeRecount38d.test_the_side_check_reads_the_planned_runs_of_the_plan_only",
                  T_D + "::OrderOfTheBlock38d.test_the_block_start_signal_before_go",
                  T_D + "::NegativeRecount38d.test_the_errors_row_with_a_repeated_journal_of_the_closed_table",
                  T_D + "::Files38d.test_new_files_no_machine_paths_no_forbidden_words"]},
    "tests/test_stand_v38c.py": {
        "findings": [],
        "why": "тесты дополнений: первое дополнение — принятая запись (его суммы пересчитываются по его записям; запись, "
               "которую заменяет второе дополнение, несёт прежние байты, остальные — байты рабочей копии); второе "
               "дополнение пересчитывается побайтно вместе с замыканием и числами строк; отказы программы второго "
               "дополнения",
        "tests": [T_C + "::Addendum38c.test_sums_of_the_entries_and_of_the_addendum",
                  T_C + "::Addendum38c.test_the_first_addendum_record_of_the_closure",
                  T_C + "::Addendum38c.test_the_second_addendum_is_recomputed_closure_included",
                  T_C + "::Addendum38c.test_the_second_addendum_names_every_change",
                  T_C + "::Files38c.test_new_files_only_no_machine_paths_no_forbidden_words"]},
    "stand/README_v38.md": {
        "findings": [1, 2, 3, 4, 5, 6],
        "why": "разд. 20: находки перепроверки части 3, исправления и тесты, второе дополнение и порядок этапа 2; "
               "числа тестов в разд. 6; новая программа в разд. 1",
        "tests": [T_D + "::Files38d.test_new_files_no_machine_paths_no_forbidden_words",
                  T_C + "::Files38c.test_new_files_only_no_machine_paths_no_forbidden_words"]},
}
NEW = {   # a new file (path under CV) -> group, why, tests
    "stand/addendum2_v38.py": {
        "group": "addendum2_record",
        "why": "программа второго дополнения: записи, суммы, замыкание, числа строк по архиву пробного прогона этапа 1, "
               "`addendum76_2.json` и `ADDENDUM76_2.md`; `addendum_v38.py` и файлы первого дополнения не меняются",
        "tests": [T_C + "::Addendum38c.test_the_second_addendum_is_recomputed_closure_included",
                  T_C + "::Addendum38c.test_the_second_addendum_names_every_change"]},
}
FINDINGS_RU = [   # the recheck of part 3 (stage D): 1 minor and 5 nits, in its order
    ("minor", "`estimator_of_block` принимал блок этапа 2 без моста при любом `run_kind`: копия тестового прогона "
              "этапа 2 с `run_kind` = main давала `configured` false, `ok` true, проблем нет",
     "`run_kind` из `run_start` передаётся в `estimator_of_block`; без `estimator_declared` блок допускается только при "
     "`run_kind` = test, иначе проблема «stage-2 run of kind <вид> without the bridge», `ok` false; правило "
     "`RULES['bridge']`; с мостом вид прогона не важен (тестовый прогон с мостом допустим)",
     ["OrderOfTheBlock38d.test_a_test_run_of_stage_2_without_the_bridge",
      "Stage2Binding38d.test_a_trial_or_main_run_of_stage_2_without_the_bridge"]),
    ("nit", "проверка `run_start.plan_sha256` в `sidecheck_v38.input_of_evidence` не имела теста",
     "код не менялся; копия с изменённым `plan.json`: прогон отклонён («another plan»), `runs_refused` — только "
     "triple-01, проверка не проходит, пакетов нет",
     ["NegativeRecount38d.test_the_side_check_reads_the_planned_runs_of_the_plan_only"]),
    ("nit", "проверка `go_sent` чужой задачи в `evaluate_v38.clock_start_order` не имела теста",
     "код не менялся; `go_sent` третьей задачи между `clock_start_reply` и `clients_go` даёт ровно проблему «a go_sent "
     "names a task that is not declared in the block»",
     ["OrderOfTheBlock38d.test_the_block_start_signal_before_go"]),
    ("nit", "повторённый журнал клиента (`client_journal_of`) и повторённый журнал фона (`background_journal_of`) не "
            "имели теста",
     "код не менялся; журнал клиента A первого блока и журнал фона третьего блока вдвое: `count` null с причинами "
     "«2 journals …», сверка 410 клиента A null; у второго блока число прежнее",
     ["NegativeRecount38d.test_the_errors_row_with_a_repeated_journal_of_the_closed_table"]),
    ("nit", "строка документации `evaluate_v38` обещала строгое «>» для нижней границы возраста, код и README_v38.md "
            "требуют «≥»",
     "строка документации исправлена на «>=»; поведение не менялось", []),
    ("nit", "`article5/SHA256.json` не вошёл в коммит 3.8 (42029538), хотя README_v38.md, разд. 16, п. 11 велит "
            "`checksums.py --write` в том же коммите",
     "правки не требует: файл обновлён отдельным коммитом вслед (51cf1853), затем после плана (c5a37692) и пробного "
     "прогона (780747b0) этапа 1; после фиксации второго дополнения — так же", []),
]
STAGE2_ORDER_RU = [
    "второе дополнение (`addendum2_sha256`, перечень изменений, ограничения этапа 2) — Codex; Codex принимает; сумма "
    "записывается в `claude.MD`; `list_sha256` и `addendum_sha256` не меняются;",
    "план этапа 2: `python -X utf8 -B analyses/claude_validation/common/stand/plan_v38.py --seed {seed} --stage 2 "
    "{args} --out <план этапа 2> --message34-published` (Python {python}, как у плана этапа 1) — тем же числом и "
    "теми же параметрами, что план этапа 1 (`pilot76_runs/stage1/plan.json`, SHA-256 `{plan1}`), тот же план с Ф на "
    "месте Д; совпадение проверяет `plan_v38.same_plan_with_f_for_d(план этапа 1, план этапа 2)`; `plan_v38.py` — "
    "запись первого дополнения, не изменена (`{plan_prog}`), ею сгенерирован план этапа 1; план этапа 2 и его SHA-256 "
    "публикуются до пробного прогона этапа 2;",
    "пробный прогон этапа 2: `python -X utf8 -B analyses/claude_validation/common/stand/coordinator_v38.py <каталог> "
    "--plan <план этапа 2> --run-kind trial --estimator-root <копия main с pilot132.py и замыканием live96> "
    "--estimator-python <интерпретатор оценивателя>`: решения записываются, не исполняются; `evaluate_v38` (пробный "
    "вид, мост и возраст меток, `estimator_ok`) и `sidecheck_v38.py --evidence` публикуются до первого исполняемого "
    "блока этапа 2;",
    "основной прогон этапа 2: то же с `--run-kind main`; `evaluate_v38`; результаты — с `list_sha256`, "
    "`addendum_sha256` и `addendum2_sha256` и с ограничениями разд. 6;",
    "без моста координатор пробный и основной прогоны этапа 2 отклоняет до создания каталога "
    "(`CoordinatorStage2Refusal38d`); прогон этого вида без моста слой пересчёта отмечает проблемой каждого блока "
    "(находка 1)."]
NOT_YET_RU = [
    "принятие Codex второго дополнения и запись `addendum2_sha256` в `claude.MD`;",
    "план этапа 2 и его SHA-256 (генерируется после принятия, до пробного прогона этапа 2);",
    "`common/README.md` (число тестов) и `article5/SHA256.json` устарели до фиксации; обновляются, как после "
    "фиксации 3.8, отдельным коммитом вслед."]
DEVIATIONS_RU = [
    "`tests/test_pilot76.py`: к `NOT_ENTRIES` добавлены `addendum76_2.json` и `ADDENDUM76_2.md` (одна правка, как "
    "п. 7 первого дополнения), docstring и таблица `pilot76/README.md` приведены в соответствие; `test_pilot76.py` и "
    "`pilot76/README.md` не входят ни в основной список, ни в дополнения;",
    "первое дополнение не пересобирается: `addendum_v38.py` не менялся, его вывод на рабочей копии после второго "
    "дополнения отличается от `addendum76.json` суммами заменённых файлов (и замыканием); первое дополнение проверяется "
    "по его собственным суммам и по полю `replaces` второго (`tests/test_stand_v38c.py`, `Addendum38c`)."]


class Refused(Exception):
    pass


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def first_record() -> dict:
    doc = json.loads(FIRST.read_text(encoding="utf-8"))
    if A1.list_sha(doc["entries"]) != doc["addendum_sha256"] or doc["addendum_sha256"] != FIRST_SHA256 \
            or len(doc["entries"]) != FIRST_FILES or doc["files"] != FIRST_FILES:
        raise Refused("addendum76.json is not the accepted first addendum (addendum_sha256 or entries)")
    return doc


def v38_files() -> set:
    """Every file of 3.8 in stand/ and tests/ (as the tests of the first addendum list them)."""
    return ({f"{CV}stand/{p.name}" for p in (COMMON / "stand").glob("*_v38*") if p.is_file()}
            | {f"{CV}tests/{p.name}" for p in (COMMON / "tests").glob("test_stand_v38*.py")})


def test_defined(ref: str) -> bool:
    """A test 'tests/<file>::<Class>.<method>' is defined in its file (read as text, not imported)."""
    rel, name = ref.split("::")
    cls, meth = name.split(".")
    text = (COMMON / rel).read_text(encoding="utf-8")
    return bool(re.search(rf"^class {re.escape(cls)}\(", text, re.M)) and bool(
        re.search(rf"^    def {re.escape(meth)}\(self", text, re.M))


def entries(first: dict) -> list:
    """The entries of this addendum, checked against the first addendum and the working copy."""
    one = {e["path"]: e for e in first["entries"] if e["source"] == "branch"}
    out = []
    for rel, x in CHANGES.items():
        path = CV + rel
        if path not in one:
            raise Refused(f"{rel}: listed as changed but not an entry of the first addendum")
        data = (COMMON / rel).read_bytes()
        if sha(data) == one[path]["sha256"]:
            raise Refused(f"{rel}: listed as changed but its bytes are those of the first addendum")
        out.append({"source": "branch", "rev": "this_commit", "path": path, "sha256": sha(data), "bytes": len(data),
                    "group": one[path]["group"], "replaces": {"sha256": one[path]["sha256"],
                                                              "bytes": one[path]["bytes"]}})
    for rel, x in NEW.items():
        path = CV + rel
        if path in one:
            raise Refused(f"{rel}: listed as new but an entry of the first addendum")
        data = (COMMON / rel).read_bytes()
        out.append({"source": "branch", "rev": "this_commit", "path": path, "sha256": sha(data), "bytes": len(data),
                    "group": x["group"], "replaces": None})
    listed = {e["path"] for e in out}
    for path, e in one.items():
        if path not in listed and sha((REPO / path).read_bytes()) != e["sha256"]:
            raise Refused(f"{path}: its bytes differ from the first addendum and it is not listed as changed")
    extra = v38_files() - set(one) - listed
    if extra:
        raise Refused(f"files of 3.8 in neither addendum: {sorted(extra)}")
    if listed & {e["path"] for e in A1.freeze_entries()}:
        raise Refused("an entry of the second addendum is an entry of freeze76.json")
    for x in list(CHANGES.values()) + list(NEW.values()):
        for ref in x["tests"]:
            if not test_defined(ref):
                raise Refused(f"the test {ref} is not defined in its file")
    return sorted(out, key=lambda e: (e["source"], e["path"]))


def closure(ents: list, first: dict) -> dict:
    """The changed and new Python files, and every root of the first addendum whose recorded closure holds a changed
    file, imported each in a fresh interpreter under the audit hook of addendum_v38.DRIVER; the files they opened."""
    frozen = {e["path"]: e for e in A1.freeze_entries() if e["source"] == "branch"}
    one = {e["path"]: e for e in first["entries"] if e["source"] == "branch"}
    mine = {e["path"]: e for e in ents}
    changed = {p for p, e in mine.items() if e["replaces"] is not None}
    rec = first["closure"]
    affected = sorted(r for r, f in rec["roots"].items() if isinstance(f, list) and set(f) & changed)
    affected_rt = sorted(r for r, x in rec["runtime_roots"].items() if set(x["files"]) & changed)
    todo = sorted({p for p in mine if p.endswith(".py")} | set(affected))
    roots, runtime, files = {}, {}, {}
    for path in todo + affected_rt:
        r = subprocess.run([sys.executable, "-I", "-B", "-c", A1.DRIVER, str(REPO), str(REPO / path)],
                           capture_output=True, text=True, encoding="utf-8", env=A1.child_env(), cwd=str(HERE),
                           timeout=600)
        if r.returncode != 0:
            roots[path] = {"error": r.stderr[-1500:].replace(str(REPO), "<repo>")}
            continue
        rels = sorted(Path(f).resolve().relative_to(REPO).as_posix() for f in json.loads(r.stdout.strip()
                                                                                         .splitlines()[-1]))
        if path in affected_rt:
            runtime[path] = {"via": rec["runtime_roots"][path]["via"], "files": rels}
        else:
            roots[path] = rels
        for rel in rels:
            if rel in files:
                continue
            data = (REPO / rel).read_bytes()
            s = sha(data)
            if rel in mine:
                cls = "v38_2" if mine[rel]["sha256"] == s else "v38_differs"
            elif rel in one:
                cls = "v38" if one[rel]["sha256"] == s else "v38_differs"
            elif rel in frozen:
                cls = "frozen" if frozen[rel]["sha256"] == s else "frozen_differs"
            else:
                cls = "other"
            files[rel] = {"sha256": s, "bytes": len(data), "class": cls}
    by = {c: sorted(p for p, x in files.items() if x["class"] == c)
          for c in ("v38_2", "v38", "v38_differs", "frozen", "frozen_differs", "other")}
    errors = sorted(p for p, v in roots.items() if isinstance(v, dict))
    return {"rule": "as addendum_v38 (closure76.py): every root in a fresh interpreter (-I -B), imported (not run as a "
                    "program), the audit hook of addendum_v38.DRIVER records every file opened and refuses any write, "
                    "process start and socket; roots: every Python entry of this addendum and every root of the first "
                    "addendum (of run time included) whose recorded closure holds a changed file; classes v38_2 (an "
                    "entry of this addendum with its bytes), v38 (an entry of the first addendum not replaced, with its "
                    "bytes), v38_differs, frozen (an entry of freeze76.json with its bytes), frozen_differs, other",
            "roots_of_the_first_addendum_affected": affected, "runtime_roots_affected": affected_rt,
            "roots": roots, "runtime_roots": runtime, "files": dict(sorted(files.items())),
            "classes": {c: len(v) for c, v in by.items()}, "v38_differs": by["v38_differs"],
            "frozen_differs": by["frozen_differs"], "other": by["other"], "root_errors": errors,
            "closed": not (by["v38_differs"] or by["frozen_differs"] or by["other"] or errors)}


def _records(z: zipfile.ZipFile, name: str) -> list:
    return [json.loads(x) for x in z.read(name).decode("utf-8").splitlines() if x.strip()]


def _one(items: list, what: str):
    if len(items) != 1:
        raise Refused(f"the archive: {len(items)} {what}")
    return items[0]


def line_counts(zpath: Path = TRIAL_ZIP) -> dict:
    """The registered lines per task of every block of the archive of the trial run of stage 1 (see the module
    docstring, Counts)."""
    raw = zpath.read_bytes()
    z = zipfile.ZipFile(io.BytesIO(raw))
    names = z.namelist()
    plan_raw = z.read("plan.json")
    plan1 = (STAGE1 / "plan.json").read_bytes()
    groups, until, total_cut, rule, complete = {}, [], 0, Counter(), Counter()
    blocks = 0
    for t in sorted({n.split("/")[0] for n in names if n.startswith("triple-")}):
        co = _records(z, f"{t}/journals/coordinator.jsonl")
        rec = _records(z, _one([n for n in names if n.startswith(f"{t}/journals/recipient-")
                                and n.endswith(".jsonl")], f"recipient journals in {t}"))
        ctrl = _records(z, _one([n for n in names if n.startswith(f"{t}/loop/controller-")
                                 and n.endswith(".jsonl")], f"controller journals in {t}"))
        decl = [r for r in co if r.get("event") == "declare"]
        for d in sorted((r for r in co if r.get("event") == "declare_block"), key=lambda r: r["order"]):
            b = d["block"]
            blocks += 1
            obs = _one([r for r in rec if r.get("event") == "observe" and r.get("block") == b], f"observe in {t}")
            dec = _one([r for r in ctrl if r.get("event") == "decision" and r.get("block") == b], f"decision in {t}")
            until.append(obs["line_clock"]["until_ns"])
            for task in obs["tasks"]:
                dd = _one([r for r in decl if r.get("block") == b and all(r.get(k) == task.get(k) for k in
                                                                           ("session", "task", "operation"))],
                          f"declare records of a task in {t}")
                g = "A" if dd["side"] == "regular" else f"B {d['b_state']}"
                ref = (dec.get("diagnostic_reference") or {}).get(dd["key"])
                n_snap = len(task["lines"])
                n_cut = sum(1 for x in task["lines"] if x["received_ns"] < CUT_NS)
                total_cut += n_cut
                complete[str(task.get("lines_complete"))] += 1
                x = groups.setdefault(g, {"tasks": 0, "lines_in_the_snapshot": Counter(),
                                          "lines_before_the_cut": Counter(), "reference": Counter()})
                x["tasks"] += 1
                x["lines_in_the_snapshot"][str(n_snap)] += 1
                x["lines_before_the_cut"][str(n_cut)] += 1
                x["reference"][str(ref)] += 1
                rule["agrees" if ("active" if n_cut == 5 else "quiet") == ref else "differs"] += 1
    groups = {g: {k: (dict(sorted(v.items())) if isinstance(v, Counter) else v) for k, v in x.items()}
              for g, x in sorted(groups.items())}
    same = set(groups) == set(CODEX82) and all(
        x["lines_before_the_cut"] == {str(CODEX82[g]): x["tasks"]} == x["lines_in_the_snapshot"]
        for g, x in groups.items())
    return {"archive": {"path": TRIAL_ZIP.relative_to(REPO).as_posix(), "sha256": sha(raw), "bytes": len(raw),
                        "plan_sha256": sha(plan_raw), "plan_is_the_published_plan_of_stage_1": plan_raw == plan1},
            "cut_ns": CUT_NS, "blocks": blocks, "tasks": sum(x["tasks"] for x in groups.values()),
            "until_ns": [min(until), max(until)], "groups": groups, "lines_before_the_cut": total_cut,
            "registration_complete": dict(sorted(complete.items())),
            "rule_five_lines_active": {"agrees_with_the_reference": rule["agrees"], "of": sum(rule.values())},
            "codex_82": CODEX82, "same_as_codex_82": same}


def document(with_closure: bool = True) -> dict:
    fe = A1.freeze_entries()
    main_ok = A1.list_sha(fe) == A1.MAIN_LIST_SHA256 and len(fe) == A1.MAIN_LIST_FILES
    if not main_ok:
        raise Refused("freeze76.json: list_sha256 is not recomputed")
    first = first_record()
    ents = entries(first)
    groups = {}
    for e in ents:
        groups.setdefault(e["group"], []).append(e)
    what = {**{g: v[0] for g, v in A1.GROUPS.items()}, **GROUPS_NEW}
    changed = [e for e in ents if e["replaces"] is not None]
    one_branch = [e for e in first["entries"] if e["source"] == "branch"]
    plan_prog = next(e for e in first["entries"] if e["path"] == CV + "stand/plan_v38.py")
    doc = {
        "name": "addendum76_2",
        "status": "proposal of Claude (the second addendum, before stage 2), not the owner's position; it becomes part "
                  "of the freeze after Codex confirms it and addendum2_sha256 is written in claude.MD before the plan "
                  "of stage 2 is generated",
        "evidence_kind": EVIDENCE,
        "main_list": {"file": CV + "pilot76/freeze76.json", "list_sha256": A1.MAIN_LIST_SHA256,
                      "files": A1.MAIN_LIST_FILES, "recomputed_and_equal": main_ok, "changed": False},
        "first_addendum": {"file": CV + "pilot76/addendum76.json", "addendum_sha256": first["addendum_sha256"],
                           "files": first["files"], "recomputed_and_equal": True, "changed": False,
                           "accepted": "Codex message 80",
                           "branch_entries": len(one_branch), "replaced_here": len(changed),
                           "branch_entries_with_their_bytes": len(one_branch) - len(changed),
                           "entries_of_main": sum(e["source"] == "main" for e in first["entries"])},
        "revisions": {"this_commit": "the commit of the branch that adds the second addendum (named in the message "
                                     "that sends it)"},
        "list_rule": "addendum2_sha256 = SHA-256 of the UTF-8 string made of the sorted lines '<sha256>  "
                     "<source>:<path>\\n' of all entries of this addendum (of the group's entries for a group), the "
                     "rule of list_sha256 of freeze76.json and of addendum_sha256; addendum76_2.json and "
                     "ADDENDUM76_2.md are not entries",
        "effective_rule": "for stage 2 the files of 3.8 are the entries of the first addendum, an entry replaced by the "
                          "entry of this addendum with the same path, and the new files of this addendum; the results "
                          "of stage 2 are reported with list_sha256, addendum_sha256 and addendum2_sha256",
        "groups": {g: {"files": len(v), "list_sha256": A1.list_sha(v), "what": what[g]} for g, v in
                   sorted(groups.items())},
        "files": len(ents), "addendum2_sha256": A1.list_sha(ents), "entries": ents,
        "changes": [{"path": CV + rel, **CHANGES[rel]} for rel in sorted(CHANGES)],
        "new_files": [{"path": CV + rel, **NEW[rel]} for rel in sorted(NEW)],
        "findings_of_the_recheck": [{"number": i, "severity": s, "finding": f, "done": d, "tests": t}
                                    for i, (s, f, d, t) in enumerate(FINDINGS_RU, 1)],
        "stage2": {"line_counts": line_counts(), "declared_seed": PL.DECLARED_SEED, **plan_of_stage_1(plan_prog)},
        "not_yet_included": NOT_YET_RU,
        "deviations_for_codex": DEVIATIONS_RU,
    }
    doc["stage2"]["order"] = stage2_order(doc)
    doc["stage2"]["limits"] = limits_ru(doc["stage2"]["line_counts"])
    if with_closure:
        doc["closure"] = closure(ents, first)
    return doc


def plan_of_stage_1(plan_prog: dict) -> dict:
    """The published plan of stage 1 (pilot76_runs/stage1/plan.json): its sum, seed, parameters as the arguments of
    plan_v38.py, the version of Python and the program that generated it; the plan of stage 2 is generated the same
    way with --stage 2."""
    raw = (STAGE1 / "plan.json").read_bytes()
    p1 = json.loads(raw.decode("utf-8"))
    pp, gen = p1["parameters"], p1["generator"]
    args = (f"--capacity {pp['capacity_accepts']} --rate-low {pp['rates_per_s']['low']} --rate-high "
            f"{pp['rates_per_s']['high']} --z-tenths {pp['interval_rule']['z_tenths']} --min-half-width "
            f"{pp['interval_rule']['min_half_width_accepts']} --lead-ms {pp['lead_ms']}")
    return {"plan_of_stage_1": {"path": (STAGE1 / "plan.json").relative_to(REPO).as_posix(), "sha256": sha(raw),
                                "stage": p1["stage"], "seed": p1["seed"], "python": gen["python"],
                                "generator_sha256": gen["sha256"]},
            "plan_arguments": args, "arguments_as_in_the_first_addendum": A1.PLAN_ARGS.startswith(args + " "),
            "plan_program": {"path": plan_prog["path"], "sha256": plan_prog["sha256"],
                             "unchanged": sha((REPO / plan_prog["path"]).read_bytes()) == plan_prog["sha256"],
                             "generated_the_plan_of_stage_1": gen["sha256"] == plan_prog["sha256"]}}


def stage2_order(doc: dict) -> list:
    s = doc["stage2"]
    return [x.format(seed=s["declared_seed"], args=s["plan_arguments"], python=s["plan_of_stage_1"]["python"],
                     plan1=s["plan_of_stage_1"]["sha256"], plan_prog=s["plan_program"]["sha256"])
            for x in STAGE2_ORDER_RU]


GROUP_RU = {"A": "A", "B running": "B в работе", "B completed": "B завершена"}


def limits_ru(lc: dict) -> list:
    def part(name):
        x = lc["groups"][name]["lines_before_the_cut"]
        n = lc["groups"][name]["tasks"]
        return f"{GROUP_RU[name]} — " + ", ".join(f"{k} ({v} из {n} задач)" for k, v in x.items())
    lo, hi = (v // 1_000_000 for v in lc["until_ns"])
    rule = lc["rule_five_lines_active"]
    return [
        f"подсказка по числу строк (сообщения Codex 82 и 83): число зарегистрированных строк задачи к отсечке "
        f"{lc['cut_ns'] // 1_000_000} мс от сигнала блока: " + "; ".join(part(g) for g in GROUP_RU if g in lc["groups"])
        + f"; в снимке `observe` (вход оценивателя на этапе 2: строки до `until_ns`, {lo}–{hi} мс от сигнала) — то же: "
        f"{'да' if all(x['lines_in_the_snapshot'] == x['lines_before_the_cut'] for x in lc['groups'].values()) else 'нет'}"
        f"; правило «пять строк — active» совпадает с эталоном проверяющего в {rule['agrees_with_the_reference']} из "
        f"{rule['of']} задач; пересчёт по архиву пробного прогона этапа 1 в ветке (`{lc['archive']['path']}`, SHA-256 "
        f"`{lc['archive']['sha256']}`; план архива — опубликованный план этапа 1: "
        f"{'да' if lc['archive']['plan_is_the_published_plan_of_stage_1'] else 'нет'}); совпадает с сообщением 82: "
        f"{'да' if lc['same_as_codex_82'] else 'нет'}. По сообщению 83 та же подсказка повторилась в основном прогоне "
        "этапа 1 (его архив в эту ветку не входит);",
        "число строк задаётся расписанием и видами сообщений учебных заданий, а не фазой; на этапе 2 оцениватель "
        "получает те же зарегистрированные строки (размеры и моменты), поэтому совпадение метки Ф с эталоном может "
        "объясняться числом строк, а не переносимым различением фаз;",
        "план не меняется (сообщения 82 и 83): этап 2 — на плане этапа 1 с Ф на месте Д; вывод по этапу 2 ограничен "
        "этим и сообщается с этой оговоркой; для проверки переноса нужны одинаковые наблюдаемые последовательности при "
        "разных назначениях и независимая разметка каждой задачи (сообщение 82 и `TRIAL150.md` Codex);",
        "сообщение 82: по отдельному архивному расчёту программы 132 меток active у выполнявшихся B нет; это прогноз "
        "по архиву, а не исполнение этапа 2."]


def markdown(doc: dict) -> str:
    cl = doc.get("closure") or {}
    fa, ml, lc = doc["first_addendum"], doc["main_list"], doc["stage2"]["line_counts"]
    lines = [
        "# Дополнение 76, второе: исправления перепроверки части 3 к заморозке пилота (предложение Claude, перед "
        "этапом 2)", "",
        "**Статус.** Предложение Claude, а не позиция владельца. Частью заморозки второе дополнение станет после "
        "подтверждения Codex и записи `addendum2_sha256` в `claude.MD` до генерации плана этапа 2. Вид доказательства: "
        + EVIDENCE + ". Машиночитаемый список — `addendum76_2.json`, программа — `stand/addendum2_v38.py` (`--check` "
        "пересчитывает суммы, замыкание и числа разд. 6).", "",
        "## 1. Основной список и первое дополнение не меняются", "",
        f"`list_sha256` основного списка (`freeze76.json`, {ml['files']} файлов) — `{ml['list_sha256']}`; пересчитан и "
        f"совпал: {'да' if ml['recomputed_and_equal'] else 'нет'}. `addendum_sha256` первого дополнения "
        f"(`addendum76.json`, {fa['files']} записей; принято Codex в сообщении 80) — `{fa['addendum_sha256']}`; "
        f"пересчитан по его записям и совпал: {'да' if fa['recomputed_and_equal'] else 'нет'}. Из "
        f"{fa['branch_entries']} записей ветки первого дополнения второе заменяет {fa['replaced_here']}; остальные "
        f"{fa['branch_entries_with_their_bytes']} сохраняют свои байты (проверено), {fa['entries_of_main']} записи "
        "main не меняются. Ни одна запись второго дополнения не является записью основного списка. Для этапа 2 "
        "действуют записи первого дополнения, заменённые записями второго с тем же путём, и новые файлы второго; "
        "результаты этапа 2 сообщаются с `list_sha256`, `addendum_sha256` и `addendum2_sha256`.", "",
        "## 2. Записи и `addendum2_sha256`", "",
        "| Группа | Файлов | Сумма группы |", "|---|---:|---|"]
    for name, x in doc["groups"].items():
        lines.append(f"| `{name}` | {x['files']} | `{x['list_sha256']}` |")
    lines += [f"| **всё второе дополнение** | **{doc['files']}** | **`{doc['addendum2_sha256']}`** |", "",
              "Правило суммы — то же, что у `list_sha256` и `addendum_sha256`: SHA-256 строки UTF-8 из отсортированных "
              "строк `<sha256>  <source>:<path>` (два пробела, в конце `\\n`). `addendum76_2.json` и этот файл "
              "записями не являются.", "",
              "| Файл | Байт | SHA-256 | Заменяет (первое дополнение): байт, SHA-256 |", "|---|---:|---|---|"]
    for e in doc["entries"]:
        rp = e["replaces"]
        lines.append(f"| `{e['source']}:{e['path']}` | {e['bytes']} | `{e['sha256']}` | "
                     + ("— (новый файл)" if rp is None else f"{rp['bytes']}, `{rp['sha256']}`") + " |")
    lines += ["", "## 3. Изменённые и новые файлы: причина и тест", ""]
    for x in doc["changes"]:
        e = next(y for y in doc["entries"] if y["path"] == x["path"])
        lines.append(f"* `{x['path']}` (было `{e['replaces']['sha256'][:12]}…`, {e['replaces']['bytes']} байт; стало "
                     f"`{e['sha256'][:12]}…`, {e['bytes']} байт; находки: "
                     + (", ".join(str(n) for n in x["findings"]) if x["findings"] else "—")
                     + f"). Причина — {x['why']}. Тесты: "
                     + ", ".join(f"`{t.split('::')[1]}`" for t in x["tests"]) + ".")
    for x in doc["new_files"]:
        e = next(y for y in doc["entries"] if y["path"] == x["path"])
        lines.append(f"* `{x['path']}` (новый, `{e['sha256'][:12]}…`, {e['bytes']} байт). Причина — {x['why']}. "
                     "Тесты: " + ", ".join(f"`{t.split('::')[1]}`" for t in x["tests"]) + ".")
    lines += ["", "## 4. Находки перепроверки части 3 и что сделано", ""]
    for f in doc["findings_of_the_recheck"]:
        lines.append(f"{f['number']}. {f['severity']} — {f['finding']}. Сделано: {f['done']}. Тест: "
                     + (", ".join(f"`{t}`" for t in f["tests"]) if f["tests"] else "не требуется") + ".")
    rt = cl.get("runtime_roots_affected") or []
    aff = cl.get("roots_of_the_first_addendum_affected") or []
    own = {e["path"] for e in doc["entries"]}
    lines += ["", "## 5. Замыкание импорта", "",
              "Тем же способом, что в первом дополнении (`addendum_v38.DRIVER`, как `closure76.py`): каждый корень "
              "импортирован в свежем интерпретаторе (`-I -B`) с крючком аудита (запись открытых файлов; запись, "
              f"процессы и сокеты запрещены). Корни: {len(cl.get('roots') or {})} — каждый файл Python второго "
              "дополнения и каждый корень первого, в записанном замыкании которого есть изменённый файл (таких корней "
              f"первого дополнения: {len(aff)}; все они — записи второго дополнения: "
              f"{'да' if set(aff) <= own else 'нет'}); корней времени работы с изменённым файлом: {len(rt)}. Классы "
              "файлов, открытых под корнем репозитория: "
              + ", ".join(f"{k} — {v}" for k, v in (cl.get("classes") or {}).items())
              + f". Замкнуто: {'да' if cl.get('closed') else 'нет'} (нет файлов вне списков, нет файлов с другими "
              "байтами, ни один корень не отказал).", ""]
    for root, fl in (cl.get("roots") or {}).items():
        if isinstance(fl, list):
            lines.append(f"* `{root}`: {len(fl)} файлов, из них второго дополнения "
                         f"{sum((cl['files'][f]['class'] == 'v38_2') for f in fl)}, первого "
                         f"{sum((cl['files'][f]['class'] == 'v38') for f in fl)}, основного списка "
                         f"{sum((cl['files'][f]['class'] == 'frozen') for f in fl)}.")
    g = lc["groups"]
    lines += ["", "## 6. Ограничения этапа 2 (сообщения Codex 82 и 83)", "",
              f"Пересчёт по архиву пробного прогона этапа 1: блоков — {lc['blocks']}, задач — {lc['tasks']}; строк до "
              f"отсечки — {lc['lines_before_the_cut']}; регистрация строк полна (`lines_complete`) в "
              f"{lc['registration_complete'].get('True', 0)} из {lc['tasks']} задач.", "",
              "| Группа | Задач | Строк в снимке `observe` | Строк до отсечки | Эталон проверяющего |",
              "|---|---:|---|---|---|"]
    for name in GROUP_RU:
        x = g.get(name)
        if x is None:
            continue
        lines.append(f"| {GROUP_RU[name]} | {x['tasks']} | "
                     + ", ".join(f"{k}: {v}" for k, v in x["lines_in_the_snapshot"].items()) + " | "
                     + ", ".join(f"{k}: {v}" for k, v in x["lines_before_the_cut"].items()) + " | "
                     + ", ".join(f"{k}: {v}" for k, v in x["reference"].items()) + " |")
    lines += [""] + [f"* {x}" for x in doc["stage2"]["limits"]]
    lines += ["", "## 7. Как запускается этап 2", ""]
    lines += [f"{i}. {x}" for i, x in enumerate(doc["stage2"]["order"], 1)]
    lines += ["", "## 8. Что во второе дополнение не входит", ""]
    lines += [f"* {x}" for x in doc["not_yet_included"]]
    lines += ["", "## 9. Отступления для принятия Codex", ""]
    lines += [f"{i}. {x}" for i, x in enumerate(doc["deviations_for_codex"], 1)]
    lines.append("")
    return "\n".join(lines)


def texts(with_closure: bool = True) -> tuple[str, str]:
    doc = document(with_closure)
    return json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1) + "\n", markdown(doc)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="addendum2_v38")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    try:
        js, md = texts()
    except (Refused, OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        print(f"REFUSED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    doc = json.loads(js)
    if a.write:
        for p, x in ((OUT_JSON, js), (OUT_MD, md)):
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write(x)
        print(json.dumps({"addendum2_sha256": doc["addendum2_sha256"], "files": doc["files"],
                          "closed": doc["closure"]["closed"], "classes": doc["closure"]["classes"],
                          "same_as_codex_82": doc["stage2"]["line_counts"]["same_as_codex_82"]}))
        return 0 if doc["closure"]["closed"] else 1
    if a.check:
        same = [p.is_file() and p.read_bytes() == x.encode("utf-8") for p, x in ((OUT_JSON, js), (OUT_MD, md))]
        print(f"{OUT_JSON.name}: {'same' if same[0] else 'DIFFERS'}; {OUT_MD.name}: {'same' if same[1] else 'DIFFERS'}")
        return 0 if all(same) and doc["closure"]["closed"] else 1
    sys.stdout.write(js)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
