"""Addendum to the freeze of pilot 76 (Codex message 78: new files as a separate addendum with sums): the files of
format stand-v3.8 with SHA-256 and size, their import closure obtained as closure76 does it (with the programs that
run at run time only), the reference to list_sha256 of the main list (not changed), the one declared seed, the
parameters proposed before the trial run, the order of the generation of the plan, the deviations of README_v38.md
for Codex to accept, and addendum_sha256 by the rule of list_sha256.

    python -X utf8 -B addendum_v38.py [--write | --check]
    (--write writes ../pilot76/addendum76.json and ../pilot76/ADDENDUM76.md; --check recomputes both, closure
     included, and compares byte for byte; without an option the JSON is printed)
    CV_MAIN132_ROOT=<checkout of main at 470724aa or later> ... --check   also checks the three files of Codex in it

Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт.  Nothing is run of the stand: every
program of 3.8 is only imported, each in a fresh interpreter (-I -B) with the audit hook of closure76.py, which
records the files opened and refuses any write, process and socket (Python-level events only).  Git is not used.

Entries.  Fields source, rev, path (from the root of the repository), sha256, bytes, group, as in freeze76.json.
The files of 3.8 (source branch, rev this_commit: the commit that adds them, named in message 34) in five groups:
programs_v38, expected_v38 (the table of expectations and its Markdown), description_v38 (README_v38.md), tests_v38,
addendum_record (this program); and the three files of the estimator of Codex (source main, rev 470724aa): pilot132.py,
PILOT132.md, test_pilot132.py with their sums (pinned here; checked against a checkout when CV_MAIN132_ROOT is set).
addendum_sha256 = SHA-256 of the UTF-8 string of the sorted lines '<sha256>  <source>:<path>\\n' of all entries (the
rule of list_sha256 of freeze76.json; per group the same over its entries).  addendum76.json and ADDENDUM76.md are not
entries (as freeze76.json and FREEZE76.md are not entries of the main list).  No entry is an entry of freeze76.json:
the main list is not changed, and its list_sha256 is recomputed and must equal 20fbd9d3…5fc.
Closure.  Roots: every Python entry of the branch, and the roots of run time RUNTIME_ROOTS: node_v3.py, which
as_v38.py runs with runpy (not an import, so the import of as_v38 does not open it), and meter_v3.py, which node_v3
imports at run time for the role meter (as closure76.py has both as roots).  Each file opened at import under the root
of the repository is classed: v38 (an entry of the addendum), frozen (an entry of freeze76.json with the same bytes),
frozen_differs (an entry of freeze76.json whose bytes differ: must not occur) or other (neither: a gap of the list,
must not occur).  The estimator of Codex runs in a separate process with its own interpreter; its closure (the 71
files of group (a), manifest76_live96.txt, and pilot132.py) is checked by estimator_v38.py check, not here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
COMMON = HERE.parent
REPO = HERE.parents[3]
PILOT = COMMON / "pilot76"
FREEZE = PILOT / "freeze76.json"
OUT_JSON = PILOT / "addendum76.json"
OUT_MD = PILOT / "ADDENDUM76.md"
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import forecaster_v38 as FC  # noqa: E402  (forecast_of for the expected forecasts of the proposed parameters)
import plan_v38 as PL  # noqa: E402  (DECLARED_SEED, parameters)

EVIDENCE = "проверка программ на одном компьютере через 127.0.0.1, не опыт"
MAIN_LIST_SHA256 = "20fbd9d3ad69348d749aee9ae85d021b41109e4c0f32df439f7cb44a51e0a5fc"
MAIN_LIST_FILES = 178
CV = "analyses/claude_validation/common/"
GROUPS = {
    "programs_v38": ("programs of stand-v3.8 (exchange, loop roles, coordinator of the triples, reference, side "
                     "check, plan generator, loader of the base, recount layer, bridge to the estimator, table of "
                     "expectations)",
                     ["stand/recipient_v38.py", "stand/service_v38.py", "stand/client_v38.py",
                      "stand/background_v38.py", "stand/executor_v38.py", "stand/adapter_v38.py",
                      "stand/sidecheck_v38.py", "stand/forecaster_v38.py",
                      "stand/controller_v38.py", "stand/coordinator_v38.py", "stand/reference_v38.py",
                      "stand/plan_v38.py", "stand/base_v38.py", "stand/as_v38.py", "stand/evaluate_v38.py",
                      "stand/estimator_v38.py", "stand/expected_v38.py"]),
    "expected_v38": ("the table of expectations (expected_v38.py --write), not changed after the trial run",
                     ["stand/expected_v38.json", "stand/expected_v38.md"]),
    "description_v38": ("description, decisions and deviations of 3.8", ["stand/README_v38.md"]),
    "tests_v38": ("tests of 3.8", ["tests/test_stand_v38.py", "tests/test_stand_v38b.py", "tests/test_stand_v38c.py",
                                   "tests/test_stand_v38d.py"]),
    "addendum_record": ("the program of this addendum", ["stand/addendum_v38.py"]),
}
RUNTIME_ROOTS = {   # programs of the run that no import of an entry opens (closure76.py has both as roots)
    "stand/node_v3.py": "as_v38.py runs it with runpy (run_name __main__) for the meter of 3.4",
    "stand/meter_v3.py": "node_v3.py --role meter imports it when it runs",
}
ESTIMATOR_REV = "470724aa0980fa75b3d153148185352b7325af01"
ESTIMATOR_FILES = {  # path -> (sha256 of the bytes at 470724aa, bytes); unchanged up to main 4a8c7b36
    "analyses/article_chain_20261221/pilot132.py":
        ("1fcbbaa7dd1a3d600246209e2a0ea18386f9e8d1b1fd6ad2fb40b7055bd2050c", 4704),
    "analyses/article_chain_20261221/PILOT132.md":
        ("cee1fdf56132fd7a655155796d69ea62fe38c45649b2c5b92dbd85b3335e991d", 8515),
    "analyses/article_chain_20261221/test_pilot132.py":
        ("8978597c76f0008dc44ff7bcece68524bcf80a659548a7ba40b3db992fc9e732", 3102),
}
PROPOSED = {"capacity_accepts": 100, "rates_per_s": {"low": 7, "high": 57},
            "interval_rule": {"name": "count_sqrt", "z_tenths": 20, "min_half_width_accepts": 2}, "lead_ms": 300}
METER_IN_WINDOW = 18          # accept records of the meter in the window of the count at the decision (see below)
RUNTIME_READS = ("pilot76/enum76_r3_result.json", "pilot76/zeros76_r4_result.json", "pilot76/manifest76_live96.txt",
                 "pilot76/freeze76.json")
TRIAL_CHECK_RU = [
    "каждый блок пробного прогона: сторона прогноза равна целевой стороне ячейки, интервал не пересекает 500 ‰ "
    "(низкая: верх интервала < 500 ‰, высокая: низ интервала ≥ 500 ‰);",
    "покрытие горизонта и ошибка прогноза (`evaluate_v38`) сообщаются по ячейкам со знаменателями;",
    "пробный блок не по той стороне меняет темп до основного прогона с записью (PILOT76.md, разд. 2); план тогда "
    "генерируется заново из того же начального числа с новым темпом и публикуется с новой SHA-256;",
    "проверка стороны (`sidecheck_v38`) по пакетам пробного прогона проходит."]
PLAN_ARGS = ("--capacity 100 --rate-low 7 --rate-high 57 --z-tenths 20 --min-half-width 2 --lead-ms 300 --out <план> "
             "--message34-published")
ORDER_RU = [
    "сообщение 34: `addendum_sha256`, `list_sha256` основного списка (не изменён), параметры и таблица ожиданий "
    "(`expected_v38.json`) — Codex;",
    "Codex принимает; суммы записываются в `claude.MD`;",
    "план этапа 1: `python -X utf8 -B analyses/claude_validation/common/stand/plan_v38.py --seed 2026122501 --stage 1 "
    f"{PLAN_ARGS}` (Python 3.12.10); план и его SHA-256 публикуются;",
    "пробный прогон этапа 1 (`coordinator_v38.py --run-kind trial`); проверки разд. 5, проверка стороны "
    "(`sidecheck_v38.py --evidence`), таблица теневых решений по парам и таблица «метка × эталон» (`evaluate_v38`) "
    "публикуются до первого исполняемого блока;",
    "основной прогон этапа 1 (`--run-kind main`); `evaluate_v38`, результаты — с `list_sha256` и `addendum_sha256`;",
    "этап 2 — на том же плане (PILOT76.md, разд. 3): тем же числом 2026122501 и теми же параметрами "
    "`plan_v38.py --seed 2026122501 --stage 2 ...` даёт тот же план с Ф на месте Д "
    "(`plan_v38.same_plan_with_f_for_d`); "
    "пробный и основной прогоны этапа 2 координатор принимает только с мостом к оценивателю (`--estimator-root`, "
    "`--estimator-python`), после подтверждения Codex."]
NOT_YET_RU = [
    "результаты пробного прогона: параметры разд. 5 — предложение, которое проверит пробный прогон (сторона прогноза, "
    "интервал, покрытие, задержка D с оценивателем на этапе 2);",
    "принятие Codex отступлений README_v38.md (разд. 15, 17, 18; перечень — разд. 9 этого файла);",
    "`common/README.md` (число тестов) и `article5/SHA256.json` устарели до фиксации (README_v38.md, разд. 16, п. 11)."]
DEVIATIONS_RU = [
    "прогон = тройка: у каждой тройки свои процессы и свой `run_id`, один получатель на прогон (README_v38.md, "
    "разд. 10, 15, п. 1);",
    "контроллер — отдельная программа `controller_v38.py` (D на его часах, как в 3.5); `base_v38.py` и `as_v38.py` — "
    "новые файлы сверх перечня (разд. 15, п. 2);",
    "`diagnostic_reference` передаётся контроллеру в каждом блоке этапа 1: теневое решение Д пишется до исполнения "
    "во всех блоках (разд. 15, п. 3);",
    "подсчитанная замена основы в `base_v38`: `accept` объявленного фонового клиента не считается обращением с "
    "неизвестным `request_id` (разд. 15, п. 4);",
    "порядок задач в сообщении `block` измерителю равен порядку открытия (разд. 15, п. 5);",
    "прогноз — по подсчёту службы за 1000 мс до `count`; он смещён вниз на часть обращений измерителя "
    "(разд. 15, п. 6);",
    "`tests/test_pilot76.py`: к `NOT_ENTRIES` добавлены два файла дополнения, docstring и таблица `pilot76/README.md` "
    "приведены в соответствие (разд. 17, п. 1; разд. 18);",
    "файлы `stand-block/2` проверяются пересчётом `coordinator_v38.block_file_v2`, а не проверкой основы "
    "(разд. 17, п. 2);",
    "блок «не исполнен» даёт `unknown` и для потерь A (разд. 17, п. 5);",
    "`at_use` загружается в процессе контроллера из проверенной копии; процесс оценивателя запускает контроллер по "
    "сообщению `prepare` координатора до `block_start`; конец процесса ожидается после `action_ack`, вне D "
    "(разд. 18);",
    "регистрация входящих строк: сигнал `clock_start` координатора перед GO клиентам (порядок по журналу "
    "координатора: `clock_start_reply`, запись `go_sent` перед GO каждому клиенту, `clients_go`; его проверяет "
    "`evaluate_v38`); начало отсчёта и моменты — `perf_counter` получателя (монотонные часы с шагом 100 нс; "
    "`time.monotonic` здесь шагает по 15,625 мс); строка регистрируется записью `line` сразу после записи, которую она "
    "вызвала; свой цикл сервера `serve_lines` (разд. 18, 19);",
    "ЦП службы: разность показаний `process_time` после соседних `cut` одного процесса; для первого блока прогона "
    "предыдущее показание — запись `process_time` сразу после записи `start` службы (до первого блока служба "
    "простаивает: координатор только спрашивает `hello`), поэтому первый блок измеряется вместе с простоем до него "
    "(разд. 18, 19);",
    "знаменатели — из `plan.json`; `runs.json` слоем пересчёта не читается (разд. 18);",
    "одно начальное число 2026122501 на оба этапа; план этапа 2 — тот же план с Ф на месте Д (разд. 18);",
    "в проверке стороны новое поле вне поведения `registration` (полнота регистрации строк); строки задачи — поведение "
    "(разд. 18);",
    "тестовый прогон этапа 2 без моста допустим (метка «нет», `estimator_not_configured`); пробный и основной прогоны "
    "этапа 2 — только с мостом (разд. 18, п. 8 отступлений)."]
DRIVER = r'''
import sys, os, json, importlib.util
root, path = sys.argv[1], sys.argv[2]
seen = set()
def hook(ev, args):
    if ev == "open":
        p, mode, flags = args[0], args[1], args[2]
        if isinstance(p, (str, bytes, os.PathLike)):
            p = os.fsdecode(p)
            if isinstance(mode, str) and any(c in mode for c in "wax+"):
                raise PermissionError("write refused: " + p)
            if isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC):
                raise PermissionError("write refused: " + p)
            seen.add(os.path.abspath(p))
    elif ev in ("subprocess.Popen", "os.system", "os.exec", "os.spawn", "os.posix_spawn") or ev.startswith("socket."):
        raise PermissionError("refused: " + ev)
    elif ev in ("os.mkdir", "os.remove", "os.rename", "shutil.rmtree", "os.rmdir"):
        raise PermissionError("refused: " + ev)
sys.addaudithook(hook)
sys.dont_write_bytecode = True
d = os.path.dirname(path)
sys.path.insert(0, d)
spec = importlib.util.spec_from_file_location("frozen_root_" + os.path.basename(path)[:-3], path)
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)
files = set(seen)
for mod in list(sys.modules.values()):
    f = getattr(mod, "__file__", None)
    if f:
        files.add(os.path.abspath(f))
r = os.path.normcase(os.path.abspath(root))
print(json.dumps(sorted(f for f in files if os.path.normcase(f).startswith(r) and os.path.isfile(f))))
'''


class Refused(Exception):
    pass


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def list_sha(entries) -> str:
    return sha("".join(sorted(f"{e['sha256']}  {e['source']}:{e['path']}\n" for e in entries)).encode("utf-8"))


def freeze_entries() -> list:
    return json.loads(FREEZE.read_text(encoding="utf-8"))["entries"]


def entries() -> list:
    out = []
    for group, (_, files) in GROUPS.items():
        for rel in files:
            p = COMMON / rel
            data = p.read_bytes()
            out.append({"source": "branch", "rev": "this_commit", "path": CV + rel, "sha256": sha(data),
                        "bytes": len(data), "group": group})
    for path, (s, n) in ESTIMATOR_FILES.items():
        out.append({"source": "main", "rev": "470724aa", "path": path, "sha256": s, "bytes": n,
                    "group": "estimator_codex"})
    return sorted(out, key=lambda e: (e["source"], e["path"]))


def child_env() -> dict:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("PYTHON", "STAND_"))}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def closure(ents: list) -> dict:
    """Every Python entry of the branch, and every root of run time, imported in a fresh interpreter under the audit
    hook; the files it opened."""
    frozen = {e["path"]: e for e in freeze_entries() if e["source"] == "branch"}
    mine = {e["path"]: e for e in ents if e["source"] == "branch"}
    roots, files, runtime = {}, {}, {}
    todo = [e["path"] for e in ents if e["source"] == "branch" and e["path"].endswith(".py")]
    todo += [CV + rel for rel in RUNTIME_ROOTS]
    for path in todo:
        r = subprocess.run([sys.executable, "-I", "-B", "-c", DRIVER, str(REPO), str(REPO / path)],
                           capture_output=True, text=True, encoding="utf-8", env=child_env(), cwd=str(HERE),
                           timeout=600)
        if r.returncode != 0:
            roots[path] = {"error": r.stderr[-1500:].replace(str(REPO), "<repo>")}
            continue
        rels = sorted(Path(f).resolve().relative_to(REPO).as_posix() for f in json.loads(r.stdout.strip()
                                                                                         .splitlines()[-1]))
        if path[len(CV):] in RUNTIME_ROOTS:
            runtime[path] = {"via": RUNTIME_ROOTS[path[len(CV):]], "files": rels}
        else:
            roots[path] = rels
        for rel in rels:
            if rel in files:
                continue
            data = (REPO / rel).read_bytes()
            s = sha(data)
            if rel in mine:
                cls = "v38" if mine[rel]["sha256"] == s else "v38_differs"
            elif rel in frozen:
                cls = "frozen" if frozen[rel]["sha256"] == s else "frozen_differs"
            else:
                cls = "other"
            files[rel] = {"sha256": s, "bytes": len(data), "class": cls}
    by = {c: sorted(p for p, x in files.items() if x["class"] == c)
          for c in ("v38", "v38_differs", "frozen", "frozen_differs", "other")}
    return {"rule": "closure76.py: every root in a fresh interpreter (-I -B), imported (not run as a program), an "
                    "audit hook records every file opened and refuses any write, process start and socket; files "
                    "under the root of the repository; classes v38 (an entry of this addendum), frozen (an entry of "
                    "freeze76.json with the same bytes), frozen_differs, other; the roots of run time (programs that "
                    "only run, as node_v3.py through as_v38.py) are imported the same way",
            "roots": roots, "runtime_roots": runtime, "files": dict(sorted(files.items())),
            "classes": {c: len(v) for c, v in by.items()},
            "frozen_differs": by["frozen_differs"], "other": by["other"], "v38_differs": by["v38_differs"],
            "root_errors": sorted(p for p, v in roots.items() if isinstance(v, dict)),
            "closed": not (by["frozen_differs"] or by["other"] or by["v38_differs"]
                           or any(isinstance(v, dict) for v in roots.values())
                           or len(runtime) != len(RUNTIME_ROOTS))}


def expected_forecasts() -> dict:
    out = {}
    for side, rate in PROPOSED["rates_per_s"].items():
        n = METER_IN_WINDOW + rate
        f = FC.forecast_of(n, PROPOSED["capacity_accepts"], PROPOSED["interval_rule"])
        out[side] = {"rate_per_s": rate, "accepts_in_window": n, "value_permille": f["value_permille"],
                     "interval_accepts": [f["interval_low_accepts"], f["interval_high_accepts"]],
                     "interval_permille": [f["interval_low_permille"], f["interval_high_permille"]],
                     "side": f["side"], "interval_off_the_threshold": (f["interval_high_permille"] < FC.THRESHOLD
                                                                        if side == "low" else
                                                                        f["interval_low_permille"] >= FC.THRESHOLD)}
    return out


def document(with_closure: bool = True) -> dict:
    fe = freeze_entries()
    main_ok = list_sha(fe) == MAIN_LIST_SHA256 and len(fe) == MAIN_LIST_FILES
    ents = entries()
    frozen_paths = {e["path"] for e in fe}
    if any(e["path"] in frozen_paths for e in ents):
        raise Refused("an entry of the addendum is an entry of freeze76.json")
    groups = {g: {"files": sum(e["group"] == g for e in ents), "list_sha256": list_sha([e for e in ents
                                                                                       if e["group"] == g]),
                  "what": GROUPS[g][0] if g in GROUPS else "the estimator of Codex (main 470724aa): program, "
                                                           "description of its input and its tests"}
              for g in list(GROUPS) + ["estimator_codex"]}
    params = PL.parameters(PROPOSED["capacity_accepts"], PROPOSED["rates_per_s"]["low"],
                           PROPOSED["rates_per_s"]["high"], PROPOSED["interval_rule"]["z_tenths"],
                           PROPOSED["interval_rule"]["min_half_width_accepts"], PROPOSED["lead_ms"])
    plan_sha = next(e["sha256"] for e in ents if e["path"].endswith("stand/plan_v38.py"))
    doc = {
        "name": "addendum76",
        "status": "proposal of Claude for message 34 (Claude -> Codex), not the owner's position; it becomes part of "
                  "the freeze after Codex confirms it and addendum_sha256 is written in claude.MD before the plan is "
                  "generated",
        "evidence_kind": EVIDENCE,
        "main_list": {"file": CV + "pilot76/freeze76.json", "list_sha256": MAIN_LIST_SHA256,
                      "files": MAIN_LIST_FILES, "recomputed_and_equal": main_ok,
                      "note": "the main list is not changed by this addendum; results are reported with both sums"},
        "revisions": {"this_commit": "the commit of the branch that adds the files of stand-v3.8 (named in message 34)",
                      "470724aa": ESTIMATOR_REV + " (main; pilot132.py, PILOT132.md, test_pilot132.py; the same bytes "
                                                  "at main 4a8c7b36)"},
        "list_rule": "addendum_sha256 = SHA-256 of the UTF-8 string made of the sorted lines '<sha256>  "
                     "<source>:<path>\\n' of all entries (of the group's entries for a group), the rule of list_sha256 "
                     "of freeze76.json; addendum76.json and ADDENDUM76.md are not entries",
        "groups": groups, "files": len(ents), "addendum_sha256": list_sha(ents), "entries": ents,
        "estimator": {
            "program": "analyses/article_chain_20261221/pilot132.py", "rev": "470724aa",
            "sha256_lf": ESTIMATOR_FILES["analyses/article_chain_20261221/pilot132.py"][0],
            "process": "one process per block: python -I -B pilot132.py in a separate copy of the 71 files of group "
                       "(a) (manifest76_live96.txt) and pilot132.py, made and verified by coordinator_v38 "
                       "(--estimator-root, --estimator-python); the controller starts it on the message prepare "
                       "before block_start and background_go and awaits its ready line, sends one input line after "
                       "observe, reads one reply and takes the labels at once with pilot132.at_use and the age "
                       "source from the sending of observe on its own clock, read after the reply "
                       "(estimator_v38.Bridge; the record estimate holds the age and the time of the exchange "
                       "send_elapsed_ns); the end of the process is awaited after action_ack; evaluate_v38 checks the "
                       "order (estimator_prepare_reply ready before block_start and background_go, estimator_prepare "
                       "before decide_received) and the age against the exchange",
            "closure": "the files the program opens when it runs on a synthetic block in the copy are the 71 files of "
                       "the closure of live96.py of group (a) and pilot132.py, none other (estimator_v38.py check); "
                       "at main 4a8c7b36 the 72 files of group (a) of main are byte for byte those of 5c6c7516",
            "environment": json.loads(FREEZE.read_text(encoding="utf-8"))["environment"],
            "input": "only the registered lines of the two tasks of the block (recipient_v38: per incoming line the "
                     "bytes read with LF, the end of the line and its registration in ns from the block start signal "
                     "clock_start on the recipient's perf_counter; lines_complete; until_ns of line_clock), with fresh "
                     "aliases; no role, command, part number, status, outcome, forecast, mode or reference; the label "
                     "is never restored from the schedule (estimator_v38.registration_of_task, make_input)"},
        "seeds": {"declared_seed": PL.DECLARED_SEED, "stages": [1, 2],
                  "rule": "plan_v38.DECLARED_SEED: one seed for both stages (PILOT76.md, sec. 3: stage 2 on the same "
                          "plan); the plan of stage 2 is the plan of stage 1 with Ф in place of Д "
                          "(plan_v38.same_plan_with_f_for_d); refused without --message34-published; "
                          "random.Random(seed) is reproducible for one version of Python: 3.12.10 (CPython) is "
                          "recorded in the plan"},
        "parameters_before_the_trial_run": {
            "rule": "PILOT76.md, sec. 2 and 7; FREEZE76.md, sec. 7, item 6: fixed before the trial run; plan_v38 has "
                    "no "
                    "default value",
            "proposed": PROPOSED, "plan_parameters": params,
            "derivation": "PILOT76.md, sec. 2: low rate about 250 permille of the capacity (below 500), high rate "
                          "about 750 (not below 500).  The count at the decision holds the accept records of the meter "
                          f"(about {METER_IN_WINDOW} in its window in the synthetic test triple of part 1, background "
                          "rate 25/s: counts 42, 45, 45) and of the background client: n = "
                          f"{METER_IN_WINDOW} + rate; with C = 100, n = 25 at 7/s and n = 75 at 57/s; the interval "
                          "count_sqrt z = 2.0, at least 2 records, does not cross 500 permille on either side",
            "expected_forecasts": expected_forecasts(),
            "trial_check": ["every block of the trial run (decisions recorded, not executed): the side of the "
                            "forecast equals the target side of its cell, and the interval does not cross 500 "
                            "permille (low: interval_high_permille < 500, high: interval_low_permille >= 500)",
                            "the coverage of the horizon and the error of the forecast (evaluate_v38) are reported "
                            "per cell with their denominators",
                            "a trial block on the wrong side changes the rate before the main run, with a record "
                            "(PILOT76.md, sec. 2); the plan is then generated again from the same seed with the new "
                            "rate and published with its new SHA-256",
                            "the side check (sidecheck_v38) on the packages of the trial run passes"]},
        "plan_generation": {
            "who": "Claude (PILOT76.md, sec. 8)",
            "program": CV + "stand/plan_v38.py", "program_sha256": plan_sha,
            "when": "after addendum_sha256 and the parameters are written in claude.MD (message 34) and Codex accepts "
                    "them; before the trial run",
            "order": ["1. message 34: addendum_sha256, list_sha256 of the main list (not changed), the parameters and "
                      "the table of expectations (expected_v38.json) to Codex",
                      "2. Codex accepts; the sums are written in claude.MD",
                      "3. the plan of stage 1: python -X utf8 -B analyses/claude_validation/common/stand/plan_v38.py "
                      "--seed 2026122501 --stage 1 --capacity 100 --rate-low 7 --rate-high 57 --z-tenths 20 "
                      "--min-half-width 2 --lead-ms 300 --out <plan> --message34-published (Python 3.12.10); the plan "
                      "and its SHA-256 are published",
                      "4. trial run of stage 1 (coordinator_v38.py --run-kind trial), the checks above, the side check "
                      "(sidecheck_v38.py --evidence) and the table of shadow decisions per pair and label x reference "
                      "(evaluate_v38) published before the first executed block",
                      "5. main run of stage 1 (--run-kind main); evaluate_v38 with list_sha256 and addendum_sha256",
                      "6. stage 2 on the same plan (PILOT76.md, sec. 3): plan_v38.py --seed 2026122501 --stage 2 with "
                      "the same parameters gives the plan of stage 1 with Ф in place of Д "
                      "(plan_v38.same_plan_with_f_for_d); its trial and main runs are accepted by coordinator_v38 only "
                      "with the bridge to the estimator (--estimator-root, --estimator-python), after Codex confirms"]},
        "not_yet_included": [
            "the results of the trial run: the parameters above are a proposal that the trial run checks (side of the "
            "forecast, interval, coverage, the delay D with the estimator in stage 2)",
            "Codex's acceptance of the deviations of README_v38.md (sec. 15, 17, 18; the list deviations_for_codex)",
            "common/README.md (number of tests) and article5/SHA256.json are stale until the commit "
            "(README_v38.md, sec. 16, item 11)"],
        "deviations_for_codex": DEVIATIONS_RU,
    }
    if with_closure:
        doc["closure"] = closure(ents)
    return doc


def markdown(doc: dict) -> str:
    g = doc["groups"]
    p = doc["parameters_before_the_trial_run"]
    ef = p["expected_forecasts"]
    cl = doc.get("closure") or {}
    lines = [
        "# Дополнение 76: файлы stand-v3.8 к заморозке пилота (предложение Claude, сообщение 34)", "",
        "**Статус.** Предложение Claude, а не позиция владельца. Частью заморозки дополнение станет после "
        "подтверждения "
        "Codex и записи `addendum_sha256` в `claude.MD` до генерации плана (сообщение 78: новые файлы — отдельным "
        "дополнением с суммами). Вид доказательства: " + EVIDENCE + ". Машиночитаемый список — `addendum76.json`, "
        "программа — `stand/addendum_v38.py` (`--check` пересчитывает суммы и замыкание).", "",
        "## 1. Основной список не меняется", "",
        f"`list_sha256` основного списка (`freeze76.json`, {doc['main_list']['files']} файлов) — "
        f"`{doc['main_list']['list_sha256']}`; пересчитан и совпал: "
        f"{'да' if doc['main_list']['recomputed_and_equal'] else 'нет'}. Ни одна запись дополнения не является записью "
        "основного списка. Результаты сообщаются с обеими суммами.", "",
        "## 2. Записи и `addendum_sha256`", "",
        "| Группа | Файлов | Сумма группы |", "|---|---:|---|"]
    for name, x in g.items():
        lines.append(f"| `{name}` | {x['files']} | `{x['list_sha256']}` |")
    lines += [f"| **всё дополнение** | **{doc['files']}** | **`{doc['addendum_sha256']}`** |", "",
              "Правило суммы — то же, что у `list_sha256`: SHA-256 строки UTF-8 из отсортированных строк "
              "`<sha256>  <source>:<path>` (два пробела, в конце `\\n`). `addendum76.json` и этот файл записями не "
              "являются.", "",
              "| Файл | Байт | SHA-256 |", "|---|---:|---|"]
    for e in doc["entries"]:
        lines.append(f"| `{e['source']}:{e['path']}` | {e['bytes']} | `{e['sha256']}` |")
    rt = cl.get("runtime_roots") or {}
    rt_files = sorted({f for x in rt.values() for f in x["files"]})
    rt_frozen = sum((cl.get("files") or {}).get(f, {}).get("class") == "frozen" for f in rt_files)
    lines += ["", "## 3. Замыкание импорта", "",
              "Каждый файл Python ветки из списка импортирован в свежем интерпретаторе (`-I -B`) с крючком аудита "
              "`closure76.py` (запись открытых файлов; запись, процессы и сокеты запрещены). Корни времени работы — "
              "`node_v3.py` (его запускает `as_v38.py` через `runpy`, импорт `as_v38` его не открывает) и "
              "`meter_v3.py` (его импортирует `node_v3 --role meter` при работе) — импортированы тем же способом, как "
              f"корни `closure76.py`; открыто файлов: {len(rt_files)}, из них в основном списке с теми же "
              f"байтами: {rt_frozen}. Классы файлов, открытых под корнем репозитория: "
              + ", ".join(f"{k} — {v}" for k, v in (cl.get("classes") or {}).items())
              + f". Замкнуто: {'да' if cl.get('closed') else 'нет'} (нет файлов вне обоих списков и нет файлов "
              "основного списка с другими байтами). Оцениватель Codex запускается отдельным процессом со своим "
              "интерпретатором; его замыкание — 71 файл группы (а) (`manifest76_live96.txt`) и `pilot132.py` — "
              "проверяет `estimator_v38.py check`. Во время работы программы 3.8 читают ещё только замороженные "
              "данные: "
              + ", ".join(f"`{x}`" for x in RUNTIME_READS) + " (последний — сам основной список).", "",
              "## 4. Начальное число", "",
              f"Одно число на оба этапа — `{doc['seeds']['declared_seed']}` (`plan_v38.DECLARED_SEED`; PILOT76.md, "
              "разд. 3: этап 2 — «на том же плане»). Тем же числом и теми же параметрами этап 2 даёт тот же план с Ф "
              "на месте Д (`plan_v38.same_plan_with_f_for_d`). Без `--message34-published` генератор число "
              "отклоняет. Версия Python 3.12.10 (CPython) записывается в план рядом с числом.", "",
              "## 5. Параметры до пробного прогона (предложение)", "",
              f"Ёмкость C = {PROPOSED['capacity_accepts']} записей `accept` за 1000 мс; темпы фона: низкий "
              f"{PROPOSED['rates_per_s']['low']}/с, высокий {PROPOSED['rates_per_s']['high']}/с; правило интервала "
              f"`count_sqrt`, Z = {PROPOSED['interval_rule']['z_tenths']} (z = 2,0), не меньше "
              f"{PROPOSED['interval_rule']['min_half_width_accepts']} записей; опережение фона "
              f"{PROPOSED['lead_ms']} мс. Основание: цель PILOT76.md, разд. 2 (около 250 ‰ и около 750 ‰ ёмкости); в "
              f"окне подсчёта к решению около {METER_IN_WINDOW} обращений измерителя (синтетическая тройка части 1, "
              "темп фона 25/с: подсчёты 42, 45, 45), отсюда n = 18 + темп.", "",
              "| Сторона | Темп, 1/с | n | Прогноз, ‰ | Интервал, записей | Интервал, ‰ | Не пересекает 500 ‰ |",
              "|---|---:|---:|---:|---|---|---|"]
    for side, x in ef.items():
        lines.append(f"| {side} | {x['rate_per_s']} | {x['accepts_in_window']} | {x['value_permille']} | "
                     f"{x['interval_accepts'][0]}–{x['interval_accepts'][1]} | "
                     f"{x['interval_permille'][0]}–{x['interval_permille'][1]} | "
                     f"{'да' if x['interval_off_the_threshold'] else 'нет'} |")
    lines += ["", "Проверка пробным прогоном (решения записываются, не исполняются):", ""]
    lines += [f"* {x}" for x in TRIAL_CHECK_RU]
    lines += ["", "## 6. Порядок генерации плана", "", "Кто: Claude (PILOT76.md, разд. 8). Когда: после записи "
              "`addendum_sha256` и параметров в `claude.MD` и до пробного прогона.", ""]
    lines += [f"{i}. {x}" for i, x in enumerate(ORDER_RU, 1)]
    lines += ["", f"Программа — `{doc['plan_generation']['program']}`, SHA-256 "
                  f"`{doc['plan_generation']['program_sha256']}` (запись дополнения).", "",
              "## 7. Оцениватель Codex (этап 2)", "",
              f"`pilot132.py` (main 470724aa, SHA-256 байтов LF `{doc['estimator']['sha256_lf']}`), один процесс "
              "на блок в отдельной копии 71 файла группы (а) и `pilot132.py` (копию делает и проверяет "
              "`coordinator_v38` по `--estimator-root`, `--estimator-python`); окружение — Python 3.12.10, numpy "
              "2.5.4, scipy 1.18.1, scikit-learn 1.9.1, joblib 1.6.0, threadpoolctl 3.8.0 (запись "
              "`estimator_declared` прогона). Контроллер запускает процесс по сообщению `prepare` до `block_start` и "
              "`background_go` и ждёт строку готовности; после `observe` — одна строка входа и один ответ; метка "
              "берётся сразу через `at_use` с возрастом от отправки `observe` до использования после ответа, по часам "
              "контроллера (без него — «нет», `elapsed_unknown`; время обмена с процессом — `send_elapsed_ns` записи "
              "`estimate`); конец процесса ожидается после `action_ack`. Порядок (`estimator_prepare_reply` с "
              "готовностью до `block_start` и `background_go`) и возраст против времени обмена проверяет "
              "`evaluate_v38`. Вход — только зарегистрированные "
              "получателем строки обеих задач (байты с LF, конец строки и её регистрация в нс от сигнала "
              "`clock_start`, флаг полноты; момент снимка из `line_clock`), со свежими псевдонимами; ролей, команд, "
              "номеров частей и эталона во входе нет; метка по расписанию не восстанавливается. При отсутствии, "
              "просрочке или неоднозначности — «нет», `no_change`, причина в записи `estimate` и в знаменателе.", "",
              "## 8. Что в дополнение ещё не входит", ""]
    lines += [f"* {x}" for x in NOT_YET_RU]
    lines += ["", "## 9. Отступления для принятия Codex (README_v38.md, разд. 15, 17, 18)", ""]
    lines += [f"{i}. {x}" for i, x in enumerate(DEVIATIONS_RU, 1)]
    lines.append("")
    return "\n".join(lines)


def texts(with_closure: bool = True) -> tuple[str, str]:
    doc = document(with_closure)
    return json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1) + "\n", markdown(doc)


def check_main132(root: Path) -> dict:
    out = {}
    for path, (s, n) in ESTIMATOR_FILES.items():
        f = root / path
        data = f.read_bytes() if f.is_file() else None
        out[path] = None if data is None else (sha(data) == s and len(data) == n)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="addendum_v38")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    try:
        js, md = texts()
    except (Refused, OSError, ValueError, KeyError) as exc:
        print(f"REFUSED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if a.write:
        for p, x in ((OUT_JSON, js), (OUT_MD, md)):
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write(x)
        doc = json.loads(js)
        print(json.dumps({"addendum_sha256": doc["addendum_sha256"], "files": doc["files"],
                          "closed": doc["closure"]["closed"], "classes": doc["closure"]["classes"]}))
        return 0 if doc["closure"]["closed"] else 1
    if a.check:
        same = [p.is_file() and p.read_bytes() == x.encode("utf-8") for p, x in ((OUT_JSON, js), (OUT_MD, md))]
        print(f"{OUT_JSON.name}: {'same' if same[0] else 'DIFFERS'}; {OUT_MD.name}: {'same' if same[1] else 'DIFFERS'}")
        env = os.environ.get("CV_MAIN132_ROOT")
        bad = False
        if env:
            res = check_main132(Path(env))
            print(json.dumps(res))
            bad = not all(res.values())
        return 0 if all(same) and not bad else 1
    sys.stdout.write(js)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
