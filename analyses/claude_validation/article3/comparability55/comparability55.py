"""Comparability of proposals before execution, plan paired55-v1 (article 3; message 49 of Codex).

Standard library only.

Pinned commits (the program checks the full hashes with git rev-parse in --from-git mode):
  2a49542 = 2a4954253b626781fc5e838c76d21ea71cb37559  plan paired55-v1: joint55/PLAN.md, inputs55.py, manifest.json
  c10df67 = c10df67bf2bcf4063059d49aec16ecaf7311891f  frozen rules: the 56 files of rules.json, runtime v1,
                                                      approval49/stock.py and approval49/PLAN.md (read only)
  d9736f7 = d9736f72df9ac1ace61f845d9a7a78ab9b38c332  joint55/rules.json; reproduce55.py with its copy
  2f19ce8 = 2f19ce877838803f57a883fe0011fdb805460e1b  my earlier paired55_check.json (checked by reproduce55)

Run (from any folder; never from inside an extracted copy):
  python -I -X utf8 -B comparability55.py --from-git REPO [--out DIR] [--no-reproduce]
      extracts the pinned commits from the Git repository REPO with `git archive` into a fresh
      temporary folder (REPO is only read: rev-parse, show, archive) and computes there;
  python -I -X utf8 -B comparability55.py [--src DIR] [--out DIR] [--no-reproduce]
      uses private copies laid out in DIR (default: the folder of this program):
        src_c10df67/, src_2a49542/.../joint55/, rules_d9736f7.json,
        repro_d9736f7/.../joint55/reproduce55.py, ref_2f19ce8/paired55_check.json.
PERIODIC.md, PERIODIC_AMEND.md and driver55.py are taken from the folder of this program.

Evidence kinds (Russian labels are stored in the JSON):
- the frozen decision functions of Codex (c10df67) are replayed on the stored planned inputs of
  paired55-v1 (2a49542) in a separate interpreter (driver55.py): "расчёт по старым записям";
  nothing is executed on the stand: no admission at the service, no application, no outcome;
- the periodic policy is MY definition (PERIODIC.md), not a frozen rule of Codex; it reads no input field;
  the corrections after review are in PERIODIC_AMEND.md;
- sample-size numbers and the plan-scheduled periodic variant are a design for a future experiment;
- every actual outcome is "не измерен": paired55-v1 was never executed.
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
import hashlib
import io
import itertools
import json
import math
import os
from pathlib import Path
import shutil
from statistics import NormalDist
import subprocess
import sys
import tarfile
import tempfile
from uuid import UUID

HERE = Path(__file__).resolve().parent
DRIVER = HERE / "driver55.py"
PERIODIC_DOC = HERE / "PERIODIC.md"
PERIODIC_AMEND = HERE / "PERIODIC_AMEND.md"

PINNED = {
    "2a49542": "2a4954253b626781fc5e838c76d21ea71cb37559",
    "c10df67": "c10df67bf2bcf4063059d49aec16ecaf7311891f",
    "d9736f7": "d9736f72df9ac1ace61f845d9a7a78ab9b38c332",
    "2f19ce8": "2f19ce877838803f57a883fe0011fdb805460e1b",
}
COMMITS = dict(plan="2a49542", rules_code="c10df67", rules_json="d9736f7", reproduce55="d9736f7",
               my_tokens="2f19ce8")
COMMIT_ROLE = {
    "2a49542": "план paired55-v1: joint55/PLAN.md, inputs55.py, manifest.json",
    "c10df67": "замороженные правила: 56 файлов rules.json и runtime v1; approval49/stock.py и approval49/PLAN.md только для чтения",
    "d9736f7": "joint55/rules.json (56 путей и сумм); reproduce55.py и его копия",
    "2f19ce8": "мой прежний paired55_check.json, который сверяет reproduce55",
}
CL = "analyses/article_chain_20261221/closed_loop"
JOINT = "analyses/article_chain_20261221/joint55"
RUNTIME = "experiments/article2-attack-state-lab-v02/workflow_queue_v1/runtime.py"
READ_ONLY_EXTRA = (CL + "/approval49/stock.py", CL + "/approval49/PLAN.md")
REF_PATH = "analyses/claude_validation/article3/joint/paired55_check.json"

SUMS = {
    "rules.json (d9736f7, = reproduce55.FROZEN)": "4fca4fd83fc9b0d6d8913a111dc0193dfa7b301644dac176ff9bc2c54a93fa6f",
    "runtime v1 (reproduce55, BASE_SHA)": "352003f9d95ec8892dfd84f369a93ed4c42a1928dcf5cd724d5e7dc605d58214",
    "inputs (message 22, manifest)": "cd38996cc9d323614499730e7d15a2ccc1c59876d2c3a9212d23502aa5f0d3eb",
    "manifest.json": "6733dd6f16f9849956641983cc943ebdcea33802ef1fc7f8ff6b54fd9a8fc49e",
    "tokens by operation (reproduce55.BY_KEY)": "3852fac6669021b706fb606f79695355a89a8160bdd600633178c061acfeeb46",
    "paired55_check.json at 2f19ce8 (reproduce55.REPORT)": "ad2ab7ab440ee68bc901a7c500130dacecdafa7db4758c6f6a4df8246ec3bace",
    "PERIODIC.md (определение исполнителя, не менялось)": "52db985e37ff8c75b790ea498e0cd5cbc97f2bb3e8a0af22a4ec65abf503caf2",
}

# set by configure()
BASE = SRC = LOOP = PLAN_DIR = RULES = REPRO = REF = None
SOURCE = {}

# plan generator constants (inputs55.py at 2a49542), used ONLY to recompute plan labels
SEED = "20261223-55"
KINDS = ("items", "access", "find", "channel", "retain")
ORDERS = ("es", "se")
KEEPS = ("e", "s")
CASES = ("steady", "flip", "both", "gap", "missing", "shadow", "wrong", "conflict")
ENDS = ("close", "cancel", "confirm")
PLAN_LABEL = "метка плана, контроллеру недоступна"

FROZEN_MODES = ("static", "phase", "observable", "ledger_phase", "ledger_direct")
REPRO_ORDER = ("phase", "observable", "ledger_phase", "ledger_direct")
SYM = {"a0": "0", "aS": "S", "aE": "E"}

EV_REPLAY = "расчёт по старым записям (замороженные правила c10df67 на сохранённых плановых входах paired55-v1; исполнения нет)"
EV_DEF = "расчёт по старым записям; политика определена мной (PERIODIC.md), входа не читает"
EV_FUTURE = "будущий опыт (проект)"
OUTCOME = "не измерен: план paired55-v1 не исполнялся"

# ------------------------------------------------------------------ policies
POLICY = {
    "static": dict(name="статический контроль", source="замороженный режим approval49 'static'",
                   level=None, evidence=EV_REPLAY),
    "phase": dict(name="метод с оценкой фазы, без чтения истории", source="замороженный режим 'phase'",
                  level="L0", evidence=EV_REPLAY),
    "observable": dict(name="прямое правило, без чтения истории", source="замороженный режим 'observable'",
                       level="L0", evidence=EV_REPLAY),
    "ledger_phase": dict(name="метод с оценкой фазы, читает историю согласования",
                         source="замороженный режим 'ledger_phase'", level="L1", evidence=EV_REPLAY),
    "ledger_direct": dict(name="прямое правило, читает историю согласования",
                          source="замороженный режим 'ledger_direct'", level="L1", evidence=EV_REPLAY),
    "P_aE": dict(name="периодическая П(aE, 1)", source="моё определение, PERIODIC.md", level=None,
                 evidence=EV_DEF),
    "P_aS": dict(name="периодическая П(aS, 1), чувствительность", source="моё определение, PERIODIC.md",
                 level=None, evidence=EV_DEF),
}
PERIODIC_ACTION = {"P_aE": "aE", "P_aS": "aS"}
LEVEL_MODES = {"L0": ("phase", "observable"), "L1": ("ledger_phase", "ledger_direct")}
LEVEL_NAME = {"L0": "phase / observable (история согласования в окне решения есть, правило её не читает)",
              "L1": "ledger_phase / ledger_direct (правило читает историю согласования)"}

# What the decision window holds.  It is the same window for all five frozen modes and on both levels:
# only the mode name differs (driver55 records packet keys and reply keys at every point).
WINDOW = ["who (session, task, operation)", "tick",
          "по каждому из трёх вызовов: sent, arrived, peer, ticket, reply.identity, reply.kind, reply.ticket, reply.stamp",
          "next.answer.policy, next.answer.seed",
          "next.answer.grant; next.answer.distorted (подменяет reserve.box в view)",
          "prepare.answer: version, latency, history (наблюдения use/advertise, не история согласования), refresh, "
          "target, service",
          "reserve.answer: box, count",
          "reserve.ledger.movements (реестр остатков)",
          "reserve.ledger.history (история согласования)"]
WINDOW_ANCHORS = "approval49/observer.py:55; ledger48/observer.py:31,34; inputs55.py:76,83,89"
READS = {
    "static": ["общая проверка входа (monitor.check_inputs) для признака valid; для решения — ничего (всегда a0)"],
    "phase": ["общая проверка и привязка службы", "реестр остатков → дефицит (shortage)",
              "grant/target/box → состояние", "код механизма из prepare.service (classify)",
              "prepare.answer.history (порядок use/advertise) → facts", "seed → choice.pick('PI_phase', ...)"],
    "observable": ["общая проверка и привязка службы", "реестр остатков → дефицит (shortage)",
                   "grant/target/box", "service.request.fields", "prepare.answer.history (use/advertise)",
                   "service.secondary[1].stored_digest"],
    "ledger_phase": ["как phase", "плюс reserve.ledger.history (история согласования) → действующая позиция (destination)"],
    "ledger_direct": ["как observable", "плюс reserve.ledger.history (история согласования) → действующая позиция (destination)"],
    "P_aE": ["ничего"], "P_aS": ["ничего"],
}
SHORT_READ = {"static": "только общая проверка входа, решение всегда a0",
              "phase": "без истории согласования (L0)", "observable": "без истории согласования (L0)",
              "ledger_phase": "с историей согласования (L1)", "ledger_direct": "с историей согласования (L1)",
              "P_aE": "ничего", "P_aS": "ничего"}
WINDOW_SAME = "одно и то же окно у обеих политик; на L0 и L1 оно одинаково, история согласования в нём есть"

# (root, path, line, text, statement); root 'loop' = closed_loop at c10df67, 'plan' = joint55 at 2a49542
ANCHORS = [
    ("loop", "approval49/observer.py", 55, "policy, seed, records, packet = window", "пакет реестра входит в окно всех режимов"),
    ("loop", "approval49/observer.py", 56, "if policy=='static':", "static передаётся базовому режиму"),
    ("loop", "approval49/observer.py", 58, "check(policy in ('phase','observable','ledger_phase','ledger_direct'))",
     "любой режим, кроме пяти, отклоняется: П(aE, 1) без нового кода не исполнить"),
    ("loop", "approval49/observer.py", 59, "extended = policy in ('ledger_phase','ledger_direct')", "историю читает только L1"),
    ("loop", "approval49/observer.py", 66, "moves = packet['movements']", "оба уровня читают реестр остатков"),
    ("loop", "approval49/observer.py", 71, "history = packet.get('history')", "чтение истории только в ветке L1"),
    ("loop", "approval49/stock.py", 56, "return dict(movements=inventory.read(db,box), history=history)",
     "получатель отдаёт историю всегда"),
    ("loop", "approval49/PLAN.md", 7, "Два первых активных режима не получают историю при вычислении",
     "п. 3: L0 не использует историю при вычислении"),
    ("loop", "ledger48/observer.py", 31, "ledger = data.pop('ledger', False)", "view передаёт весь пакет реестра"),
    ("loop", "ledger48/observer.py", 34, "return policy, seed, records, ledger", "пакет — четвёртый элемент окна"),
    ("loop", "contrast26/run.py", 38, "selected = 'a0'", "static и прямое правило начинают с a0"),
    ("loop", "contrast26/run.py", 45, "selected = operation_control.direct(records, tick)", "прямое правило"),
    ("loop", "reservation/monitor.py", 13, "reply=dict(r['reply'],answer=ans))",
     "view сохраняет весь reply, кроме answer (в том числе stamp)"),
    ("loop", "reservation/monitor.py", 15, "if raw['distorted'] is not None:", "view подменяет box"),
    ("loop", "reservation/monitor.py", 63, "code, = classify(who['operation'],service)", "фазовый способ: код механизма"),
    ("loop", "reservation/monitor.py", 83, "return choice.pick('PI_phase',answer['phases'],answer['facts'],seed)", "фазовый выбор"),
    ("loop", "operation_control.py", 24, "if grant is None or target != box or grant == target:", "прямое правило"),
    ("loop", "admission.py", 19, "CHANGE_BUDGET = 1", "бюджет: одно изменение на задачу"),
    ("loop", "admission.py", 45, "def decide(candidate, snapshot, current):", "допуск"),
    ("loop", "admission.py", 49, "if candidate == 'a0':", "a0 допускается без чтения строк допуска"),
    ("loop", "admission.py", 50, "return dict(action='a0', reason='hold')", "допущено a0"),
    ("loop", "estimate.py", 86, "if policy=='periodic':", "прежняя периодическая политика Codex"),
    ("loop", "estimate.py", 87, "return 'aE'", "её действие"),
    ("loop", "estimate.py", 101, "spent=0,remaining=1", "бюджет не расходуется между задачами"),
    ("loop", "reservation/run.py", 73, "candidate = action(arm,who,window,tick,frame['answer'],assignment['seed'])", "предложение"),
    ("loop", "reservation/run.py", 76, "valid = answer['valid'] and at-order['sent']<250_000_000",
     "признак valid для допуска берётся из ответа замороженного режима; для П не определён"),
    ("loop", "reservation/run.py", 77, "entry = authorize(candidate,first,fresh,issued,at,valid)", "допуск по свежему ответу и времени"),
    ("loop", "reservation/run.py", 80, "request(calls,peers,'service','apply',who,action=entry['action'],version=1)",
     "применение у службы: видно только при исполнении"),
    ("plan", "inputs55.py", 76, "packet = dict(movements=moves,history=history)", "пакет плана: реестр и история"),
    ("plan", "inputs55.py", 83, "reserve = dict(box=target,count=0,ledger=packet)", "пакет в ответе reserve"),
    ("plan", "inputs55.py", 89, "stamp=sent+9", "reply.stamp во всех трёх ответах"),
    ("plan", "PLAN.md", 14, "независимые экземпляры", "п. 2: каждый запуск — отдельный экземпляр"),
    ("plan", "PLAN.md", 15, "допуск у исполнителя и применение учитываются раздельно", "п. 3"),
    ("plan", "PLAN.md", 16, "Отдельно приводим предложение, допуск, применение и конечный исход", "п. 4"),
]

LEVEL_PAIRS = [("phase", "observable", "фаза против прямого правила на тех же полях"),
               ("phase", "static", "фаза против статического контроля"),
               ("observable", "static", "прямое правило против статического контроля"),
               ("phase", "P_aE", "фаза против периодической"),
               ("observable", "P_aE", "прямое правило против периодической")]
LEVEL_SENS = [("phase", "P_aS", "фаза против периодической aS (чувствительность)"),
              ("observable", "P_aS", "прямое правило против периодической aS (чувствительность)")]
FREE_PAIRS = [("P_aE", "static", "периодическая против статического контроля"),
              ("P_aS", "static", "периодическая aS против статического контроля (чувствительность)"),
              ("P_aE", "P_aS", "две периодические (чувствительность)")]
CROSS_PAIRS = [("phase", "ledger_phase", "изменение состава читаемых сведений: метод с фазой, без истории → с историей"),
               ("observable", "ledger_direct", "изменение состава читаемых сведений: прямое правило, без истории → с историей")]

# sample size design
ALPHA, POWER = 0.05, 0.80
DELTAS = (0.05, 0.10, 0.20)
EPSILONS = (0.0, 0.019, 0.05)
N_FIXED = (60, 480)
EPS_NOTE = ("ε — доля блоков с разным исходом при одинаковых предложениях (шум исполнения). 0,019 = 3/160 — "
            "верхняя 95%-я граница по правилу трёх для 0/160 различий исходов при общем прогнозе в сверке 79 "
            "Codex (сообщение 48; мной не пересчитано). Это другой интерфейс (reservation, не paired55), а правило "
            "трёх предполагает 160 независимых единиц; Codex для reservation прямо пишет: «Независимость 800 "
            "исполнений не предполагаем» (сообщение 49). При зависимости единиц граница 0,019 занижена, поэтому "
            "объём показан и при ε = 0,05.")

# periodic: timing statement (mtime of the files in the executor's folder, read by the reviewer)
TIMING = dict(
    folder="рабочий каталог исполнителя вне репозитория",
    mtimes={"PERIODIC.md": "2026-12-24 05:18:24", "driver55.py": "2026-12-24 05:18:42",
            "comparability55.py": "2026-12-24 05:22:48"},
    statement="«Определение записано до расчёта» подтверждается только порядком времени изменения файлов в каталоге "
              "исполнителя (PERIODIC.md раньше драйвера и программы; часы ноутбука, +03:00). Это не доказательство: "
              "время файла можно изменить, в Git оно не сохраняется. Исходов плана нет, а П(aE, 1) и П(aS, 1) дают "
              "одинаковые числа, поэтому выбор действия не мог быть подогнан под исходы.")


class CheckFailed(Exception):
    pass


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def lf(b: bytes) -> bytes:
    return b.replace(b"\r\n", b"\n")


def clean_env():
    return {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}


# ------------------------------------------------------------------ sources
def configure(base: Path):
    global BASE, SRC, LOOP, PLAN_DIR, RULES, REPRO, REF
    BASE = base.resolve()
    SRC = BASE / "src_c10df67"
    LOOP = SRC / CL
    PLAN_DIR = BASE / "src_2a49542" / JOINT
    RULES = BASE / "rules_d9736f7.json"
    REPRO = BASE / "repro_d9736f7" / JOINT / "reproduce55.py"
    REF = BASE / "ref_2f19ce8" / "paired55_check.json"


def git(repo, *args) -> bytes:
    env = dict(os.environ, GIT_CONFIG_COUNT="3",
               GIT_CONFIG_KEY_0="safe.directory", GIT_CONFIG_VALUE_0="*",
               GIT_CONFIG_KEY_1="core.longpaths", GIT_CONFIG_VALUE_1="true",
               GIT_CONFIG_KEY_2="core.autocrlf", GIT_CONFIG_VALUE_2="false", MSYS_NO_PATHCONV="1")
    proc = subprocess.run(["git", "-C", str(repo), *args], env=env, capture_output=True, timeout=600)
    if proc.returncode != 0:
        raise CheckFailed("git %s failed: %s" % (args[0], proc.stderr.decode("utf-8", "replace")[-500:]))
    return proc.stdout


def resolve(repo, short) -> str:
    full = git(repo, "rev-parse", "--verify", short + "^{commit}").decode().strip()
    if full != PINNED[short]:
        raise CheckFailed("закреплённый коммит %s даёт %s, ожидалось %s" % (short, full, PINNED[short]))
    return full


def git_extract(repo, short, paths, dest: Path):
    data = git(repo, "archive", "--format=tar", resolve(repo, short), "--", *paths)
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        tf.extractall(dest, filter="data")


def extract_from_git(repo: Path, base: Path):
    """Private copies of the pinned commits in a fresh folder; REPO is only read (rev-parse, show, archive)."""
    rules_raw = git(repo, "show", resolve(repo, "d9736f7") + ":" + JOINT + "/rules.json")
    (base / "rules_d9736f7.json").write_bytes(rules_raw)
    pins = sorted(json.loads(rules_raw))
    git_extract(repo, "c10df67", [*pins, RUNTIME, *READ_ONLY_EXTRA], base / "src_c10df67")
    git_extract(repo, "2a49542", [JOINT + "/" + n for n in ("PLAN.md", "inputs55.py", "manifest.json")],
                base / "src_2a49542")
    git_extract(repo, "d9736f7", [*pins, RUNTIME, CL + "/sender", JOINT], base / "repro_d9736f7")
    (base / "ref_2f19ce8").mkdir()
    (base / "ref_2f19ce8" / "paired55_check.json").write_bytes(
        git(repo, "show", resolve(repo, "2f19ce8") + ":" + REF_PATH))
    return dict(mode="git archive закреплённых коммитов во временный каталог (полные хеши проверены git rev-parse)",
                repository="указан в командной строке (путь не записывается)",
                extracted={"c10df67": "%d файлов rules.json, runtime v1, approval49/stock.py, approval49/PLAN.md" % len(pins),
                           "2a49542": "joint55: PLAN.md, inputs55.py, manifest.json",
                           "d9736f7": "joint55/rules.json; для reproduce55: 56 путей, runtime v1, closed_loop/sender/, joint55/",
                           "2f19ce8": REF_PATH})


# ------------------------------------------------------------------ integrity
def tree_sums(root: Path) -> dict:
    return {p.relative_to(root).as_posix(): sha(p.read_bytes()) for p in sorted(root.rglob("*")) if p.is_file()}


def integrity(checks):
    def check(name, ok, mine=None, ref=None):
        checks.append(dict(check=name, holds=bool(ok), value=mine, expected=ref))

    rules_raw = RULES.read_bytes()
    check("rules.json d9736f7 — замороженная сумма reproduce55", sha(lf(rules_raw)) == SUMS[
        "rules.json (d9736f7, = reproduce55.FROZEN)"], sha(lf(rules_raw)))
    rules = json.loads(rules_raw)
    check("rules.json: 56 файлов", len(rules) == 56, len(rules), 56)
    equal = [p for p, h in rules.items() if (SRC / p).is_file() and sha(lf((SRC / p).read_bytes())) == h]
    check("56 файлов c10df67 совпадают с rules.json d9736f7 (LF)", len(equal) == 56, len(equal), 56)
    rt = sha(lf((SRC / RUNTIME).read_bytes()))
    check("workflow_queue_v1/runtime.py c10df67 = BASE_SHA (57-й файл)", rt == SUMS["runtime v1 (reproduce55, BASE_SHA)"], rt)
    manifest_raw = (PLAN_DIR / "manifest.json").read_bytes()
    manifest = json.loads(manifest_raw)
    check("manifest.json 2a49542", sha(lf(manifest_raw)) == SUMS["manifest.json"], sha(lf(manifest_raw)))
    gen = sha(lf((PLAN_DIR / "inputs55.py").read_bytes()))
    check("inputs55.py 2a49542 = manifest.generator_sha256", gen == manifest["generator_sha256"], gen)
    prot = sha(lf((PLAN_DIR / "PLAN.md").read_bytes()))
    check("PLAN.md 2a49542 = manifest.protocol_sha256", prot == manifest["protocol_sha256"], prot)
    check("manifest: план, начальное значение, 960 точек",
          (manifest["plan"], manifest["seed"], manifest["n"], manifest["unique"]) == ("paired55-v1", SEED, 960, 960))
    return rules, manifest


# ------------------------------------------------------------------ separate processes
def run_driver(out_dir: Path) -> dict:
    out = out_dir / "driver55_out.json"
    proc = subprocess.run([sys.executable, "-I", "-X", "utf8", "-B", "-S", str(DRIVER), str(LOOP), str(PLAN_DIR),
                           str(out)], cwd=str(out_dir), env=clean_env(), capture_output=True, text=True,
                          encoding="utf-8", timeout=600)
    if proc.returncode != 0:
        raise CheckFailed("driver55 failed: " + proc.stderr[-2000:])
    data = json.loads(out.read_text(encoding="utf-8"))
    out.unlink()
    return data


def run_reproduce(out_dir: Path) -> dict:
    proc = subprocess.run([sys.executable, "-I", "-X", "utf8", "-B", str(REPRO), str(REF)], cwd=str(out_dir),
                          env=clean_env(), capture_output=True, text=True, encoding="utf-8", timeout=600)
    try:
        printed = ast.literal_eval(proc.stdout.strip())
    except (ValueError, SyntaxError):
        printed = None
    return dict(command="python -I -X utf8 -B reproduce55.py ref_2f19ce8/paired55_check.json",
                copy="repro_d9736f7 (d9736f7: 56 путей, runtime v1, closed_loop/sender/, joint55/)",
                exit=proc.returncode, printed=printed, stderr_tail=proc.stderr[-400:])


# ------------------------------------------------------------------ plan labels
def plan_number(*parts) -> int:
    return int(sha(json.dumps([SEED, *parts], separators=(",", ":")).encode()), 16)


def plan_name(*parts) -> str:
    return UUID(int=plan_number(*parts) % 2 ** 128, version=4).hex


def plan_labels() -> dict:
    out = {}
    for block in itertools.product(KINDS, ORDERS, KEEPS, CASES, ENDS):
        for side in (0, 1):
            out[plan_name(list(block), side, "operation")] = (block, side)
    return out


# ------------------------------------------------------------------ proposals
def proposals(points: dict) -> dict:
    """{policy: {op: (status, action)}}; status in valid / invalid / exception."""
    out = {m: {} for m in (*FROZEN_MODES, *PERIODIC_ACTION)}
    for op, r in points.items():
        for m in FROZEN_MODES:
            a = r.get("answers", {}).get(m, {"exception": "absent"})
            if "exception" in a:
                out[m][op] = ("exception", None)
            elif a.get("valid") is True:
                out[m][op] = ("valid", a.get("selected"))
            else:
                out[m][op] = ("invalid", a.get("selected"))
        for m, act in PERIODIC_ACTION.items():
            out[m][op] = ("valid", act)          # reads no field of the input (PERIODIC.md)
    return out


def admissible(r: dict) -> bool:
    return r.get("view") == "ok" and r.get("check_inputs") == "pass" and r.get("binding") == "pass"


def read_text(a, b):
    if SHORT_READ[a] == SHORT_READ[b]:
        return "обе: " + SHORT_READ[a]
    return "`%s`: %s; `%s`: %s" % (a, SHORT_READ[a], b, SHORT_READ[b])


def pair_row(a, b, label, kind, props, points, labels):
    pa, pb = props[a], props[b]
    ops = sorted(points)
    c = Counter()
    blocks = defaultdict(list)
    diff_case = Counter()
    for op in ops:
        block, side = labels[op]
        sa, xa = pa[op]
        sb, xb = pb[op]
        ok = admissible(points[op]) and sa == "valid" and sb == "valid"
        c["points"] += 1
        if not ok:
            c["not_admissible"] += 1
            c["a_" + sa] += sa != "valid"
            c["b_" + sb] += sb != "valid"
            blocks[block].append(None)
            continue
        c["admissible"] += 1
        same = xa == xb
        if same:
            c["same"] += 1
            if xa == "a0":
                c["both_hold"] += 1
            else:
                c["same_change"] += 1
        else:
            c["different"] += 1
            if xa == "a0":
                c["a_hold_b_change"] += 1
            elif xb == "a0":
                c["a_change_b_hold"] += 1
            else:
                c["change_vs_other_change"] += 1
            diff_case["%s|%s" % (block[3], block[4])] += 1
        blocks[block].append(0 if same else 1)
    checkable = {k: v for k, v in blocks.items() if None not in v}
    dist = Counter(sum(v) for v in checkable.values())
    diff_blocks = sum(1 for v in checkable.values() if sum(v) > 0)
    n_adm = c["admissible"]
    admitted = dict(
        both_propose_a0_admitted_a0=c["both_hold"],
        both_propose_a0_note="там, где обе политики предлагают a0, допущенное действие известно до исполнения: "
                             "admission.decide возвращает a0 с причиной hold, не читая строк допуска "
                             "(admission.py:49–50). Это допущенное действие, а не применение у службы",
        different_lower=0,
        different_upper_separate_admission=n_adm - c["both_hold"],
        different_upper_if_admission_equal=c["different"],
        note="допуск изменения зависит от свежего ответа службы и времени (reservation/run.py:74–77), которых во "
             "входах плана нет; нижняя граница 0 — все изменения могут быть отклонены",
        applied_at_service="не определимо до исполнения ни в одной точке: запрос apply (reservation/run.py:80) и его "
                           "исполнение у службы видны только при исполнении; PLAN.md п. 3–4 (joint55) учитывает "
                           "допуск и применение отдельно")
    lv = POLICY[a]["level"] or POLICY[b]["level"]
    if kind == "cross":
        read = "L1 дополнительно читает reserve.ledger.history (история согласования); остальное одинаково"
    else:
        read = read_text(a, b)
    ev = EV_REPLAY if all(POLICY[x]["evidence"] == EV_REPLAY for x in (a, b)) else EV_DEF
    return dict(
        pair=[a, b], names=[POLICY[a]["name"], POLICY[b]["name"]], label=label, kind=kind, level=lv,
        points=c["points"], admissible_points=n_adm, not_admissible=c["not_admissible"],
        invalid_or_exception={k: v for k, v in c.items() if k.startswith(("a_", "b_")) and k.split("_", 1)[1]
                              in ("invalid", "exception")},
        proposals=dict(same=c["same"], both_hold=c["both_hold"], same_change=c["same_change"],
                       different=c["different"], first_hold_second_change=c["a_hold_b_change"],
                       first_change_second_hold=c["a_change_b_hold"],
                       change_vs_other_change=c["change_vs_other_change"]),
        admitted=admitted,
        unit="блок (две задачи одного блока плана; блок — единица сравнения пар)",
        blocks=dict(total=len(blocks), checkable=len(checkable), with_different_proposals=diff_blocks,
                    by_number_of_different_tasks={str(k): dist.get(k, 0) for k in (0, 1, 2)}),
        p_block=(diff_blocks / len(checkable)) if checkable else None,
        p_point=(c["different"] / n_adm) if n_adm else None,
        different_by_case_and_end=dict(sorted(diff_case.items())), case_label=PLAN_LABEL,
        fields_available_at_decision=WINDOW_SAME, fields_read_by_rule=read,
        fields_read_detail={a: READS[a], b: READS[b]},
        evidence=ev, actual_outcome=OUTCOME)


# ------------------------------------------------------------------ fields: available vs read
def field_facts(points, stamp_shift):
    P = list(points.values())
    win = [r.get("window", {}) for r in P]
    packet_keys = Counter(str(w.get("packet_keys")) for w in win)
    history = sum(w.get("history_present") is True for w in win)
    stamp = sum(w.get("stamp_in_all_records") is True for w in win)
    reply_keys = Counter(str(w.get("reply_keys")) for w in win)

    def changed(key, m, what):
        n = 0
        for r in P:
            a, b = r["answers"][m], r[key][m]
            if "exception" in a or "exception" in b:
                n += a != b
            elif what == "any":
                n += (a.get("valid"), a.get("selected")) != (b.get("valid"), b.get("selected"))
            else:
                n += a.get(what) != b.get(what)
        return n
    pert = {}
    for key, label in (("without_history", "окно без reserve.ledger.history"),
                       ("stamp_shifted", "reply.stamp сдвинут во всех трёх ответах")):
        pert[key] = dict(label=label, by_mode={m: dict(answers_changed=changed(key, m, "any"),
                                                       selected_changed=changed(key, m, "selected"),
                                                       valid_changed=changed(key, m, "valid"))
                                              for m in FROZEN_MODES})
    return dict(
        available_at_decision=WINDOW,
        available_note="одно окно у всех пяти замороженных режимов и на обоих уровнях: различается только имя режима",
        available_anchors=WINDOW_ANCHORS,
        read_by_rule=READS,
        history=dict(field="reserve.ledger.history (история согласования)",
                     available="L0 и L1: пакет реестра {movements, history} входит в окно решения каждой точки "
                               "(inputs55.py:76,83; ledger48/observer.py:31,34; получатель отдаёт историю всегда, "
                               "approval49/stock.py:56)",
                     read="только ledger_phase и ledger_direct (approval49/observer.py:59,71). phase и observable её "
                          "не читают; approval49/PLAN.md п. 3: «Два первых активных режима не получают историю при "
                          "вычислении» — в коде это значит, что история есть в окне, но правило к ней не обращается",
                     points_with_history_in_window=history, packet_keys=dict(packet_keys)),
        stamp=dict(field="reply.stamp (во всех трёх ответах)",
                   available="L0 и L1", available_anchors="inputs55.py:89; monitor.view сохраняет весь reply, кроме answer (monitor.py:13)",
                   read="ни одно правило", points_with_stamp_in_all_records=stamp, reply_keys=dict(reply_keys)),
        perturbation=pert, stamp_shift=stamp_shift,
        evidence=EV_REPLAY + "; возмущение окна — проверка на 960 плановых входах, не доказательство для любых входов")


# ------------------------------------------------------------------ sample size
Z = NormalDist()


def n_blocks(p, delta, eps, alpha=ALPHA, power=POWER):
    """Paired binary block outcome (McNemar, Connor 1987), conservative psi = p + (1-p)*eps.

    Blocks with equal proposals are assumed to carry no systematic outcome difference; they add
    only execution noise eps.  Then delta = p * delta_d with |delta_d| <= 1, so delta <= p is required.
    """
    if p <= 0 or delta > p:
        return None
    psi = p + (1 - p) * eps
    za, zb = Z.inv_cdf(1 - alpha / 2), Z.inv_cdf(power)
    return math.ceil((za * math.sqrt(psi) + zb * math.sqrt(max(psi - delta * delta, 0.0))) ** 2 / (delta * delta))


def n_lower(p, delta, eps, alpha=ALPHA, power=POWER):
    """Same formula with the smallest admissible psi = delta + (1-p)*eps (all outcome discordances in
    discordant blocks favour one side).  The true n lies between n_lower and n_blocks."""
    if p <= 0 or delta > p:
        return None
    psi = delta + (1 - p) * eps
    za, zb = Z.inv_cdf(1 - alpha / 2), Z.inv_cdf(power)
    return math.ceil((za * math.sqrt(psi) + zb * math.sqrt(max(psi - delta * delta, 0.0))) ** 2 / (delta * delta))


def min_delta(p, n, eps):
    if p <= 0:
        return None
    if n_blocks(p, p, eps) is None or n_blocks(p, p, eps) > n:
        return None
    lo, hi = 1e-6, p
    for _ in range(80):
        mid = (lo + hi) / 2
        if n_blocks(p, mid, eps) <= n:
            hi = mid
        else:
            lo = mid
    return round(hi, 4)


def size_table(rows):
    out = []
    for r in rows:
        p = r["p_block"]
        e = dict(pair=r["pair"], label=r["label"], level="L0 → L1" if r["kind"] == "cross" else r["level"], p_block=p,
                 discordant_blocks=r["blocks"]["with_different_proposals"], checkable=r["blocks"]["checkable"],
                 evidence=EV_FUTURE)
        if not p:
            e["verdict"] = ("доля несовпадений предложений 0: при любом числе блоков опыт на этом интерфейсе не "
                            "может различить эти варианты; различие исходов было бы только шумом исполнения")
            out.append(e)
            continue
        e["n_blocks"] = {"delta=%.2f, eps=%.3f" % (d, eps): n_blocks(p, d, eps) for d in DELTAS for eps in EPSILONS}
        e["n_blocks_lower"] = {"delta=%.2f, eps=%.3f" % (d, eps): n_lower(p, d, eps) for d in DELTAS for eps in EPSILONS}
        e["grid_passes"] = {k: (math.ceil(v / r["blocks"]["checkable"]) if v else None) for k, v in e["n_blocks"].items()}
        e["min_delta"] = {"n=%d, eps=%.3f" % (n, eps): min_delta(p, n, eps) for n in N_FIXED for eps in EPSILONS}
        out.append(e)
    return out


# ------------------------------------------------------------------ periodic: assessment and proposal
def periodic_assessment(budget, rows, plan_tasks, plan_blocks):
    def row(a, b):
        return next(r for r in rows if r["pair"] == [a, b])
    active = {lv: budget[LEVEL_MODES[lv][0]]["proposed_changes"] for lv in LEVEL_MODES}
    per = budget["P_aE"]["proposed_changes"]
    vs_static = {lv: row(LEVEL_MODES[lv][0], "static")["blocks"]["by_number_of_different_tasks"] for lv in LEVEL_MODES}
    return dict(
        degenerate="на этом интерфейсе одно решение на задачу, поэтому П(aE, 1) совпадает с постоянной политикой "
                   "«всегда aE»",
        proposed_changes=dict(static=budget["static"]["proposed_changes"], L0=active["L0"], L1=active["L1"],
                              P_aE=per, of=plan_tasks),
        cost_comparable=False,
        cost_note="предел бюджета одинаков (не более одного изменения на задачу), а число предложенных изменений — "
                  "нет: %d против %d (L0) и %d (L1) из %d. Цена вмешательства несопоставима: сравнение с П(aE, 1) "
                  "смешивает действие правила с объёмом вмешательства" % (per, active["L0"], active["L1"], plan_tasks),
        withdrawn_argument="довод PERIODIC.md («Почему такой период», п. 2), будто период k > 1 обязательно требует "
                           "общего счётчика и связывает блоки, неверен: расписание можно задать планом внутри блока, "
                           "без счётчика между блоками; например, изменение в одной из двух задач каждого блока даёт "
                           "%d изменений из %d (сторону надо задавать правилом плана, иначе изменение смешано со "
                           "стороной блока)" % (plan_blocks, plan_tasks),
        executable_on_frozen_interface=False,
        executable_note="П(aE, 1) нельзя исполнить на замороженном интерфейсе без нового кода: "
                        "approval49/observer.py:58 отклоняет любой режим, кроме пяти, а признак valid, который идёт "
                        "в допуск (reservation/run.py:76), для неё не определён. Её строки в таблице — сравнение "
                        "предложений, а не исполнимого варианта",
        proposal=dict(
            status="проект будущего опыта; предложения и исходы этого варианта не считались",
            name="П_план(aE, m), m = %d или %d из %d" % (active["L0"], active["L1"], plan_tasks),
            rule=["в каждом блоке не более одного изменения: изменяются m задач из %d в m блоках из %d"
                  % (plan_tasks, plan_blocks),
                  "блоки и сторону внутри блока выбирает правило, зависящее только от идентификаторов плана "
                  "(например, порядок по inputs55.number(block, <метка>) с меткой, записанной заранее), а не от "
                  "исходов, полей входа или предложений активных политик",
                  "отбор поровну по сохраняемому параметру keep: по %d блоков с keep = e и keep = s при m = %d, "
                  "по %d при m = %d" % (active["L0"] // 2, active["L0"], active["L1"] // 2, active["L1"]),
                  "действие aE, вариант чувствительности aS; ни одно поле входа не читается",
                  "m = %d соответствует фазовому способу L0 (против статического контроля различие у него в одной задаче "
                  "блока в %d блоках, в двух задачах — в %d), m = %d — уровню L1 (%d / %d)" % (
                      active["L0"], vs_static["L0"]["1"], vs_static["L0"]["2"], active["L1"],
                      vs_static["L1"]["1"], vs_static["L1"]["2"])],
            changes_per_task={str(active["L0"]): active["L0"] / plan_tasks, str(active["L1"]): active["L1"] / plan_tasks},
            must_before_execution="метку правила, отбор, действие, признак valid для допуска и код исполнения нужно "
                                  "определить, заморозить и сверить до исполнения; новый код — отдельная версия, "
                                  "замороженные файлы c10df67 не меняются"),
        definition_timing=TIMING,
        evidence=EV_FUTURE)


# ------------------------------------------------------------------ diagnostics
def diagnostics(points, labels):
    phase_sets = {}
    for m in ("phase", "ledger_phase"):
        sizes = Counter()
        q0 = Counter()
        for op, r in points.items():
            a = r["answers"][m]
            sizes[len(a.get("phases") or [])] += 1
            q0["q0 в наборе" if "q0" in (a.get("phases") or []) else "без q0"] += 1
        phase_sets[m] = dict(set_size={str(k): v for k, v in sorted(sizes.items())}, q0=dict(q0))
    return dict(
        true_phase=("не определена на входах плана: inputs55.py не содержит эталонных фаз (строка документации: "
                    "'no ... hidden reference phases'), PLAN.md запрещает подстановку эталонной роли. Диагностика "
                    "по истинной фазе возможна только на архиве approval49 (truth.jsonl) и в эту таблицу не входит."),
        phase_sets=phase_sets,
        common_check=dict(Counter(r.get("check_inputs") for r in points.values())),
        service_binding=dict(Counter(r.get("binding") for r in points.values())),
        classifier_codes=dict(sorted(Counter(",".join(r["codes"]) if isinstance(r.get("codes"), list)
                                             else str(r.get("codes")) for r in points.values()).items())),
        single_code=sum(isinstance(r.get("codes"), list) and len(r["codes"]) == 1 for r in points.values()),
        seed_is_int=sum(r.get("seed_is_int") is True for r in points.values()),
        state=dict(sorted(Counter(str(r.get("state")) for r in points.values()).items())),
        keep_balance_blocks=dict(sorted(Counter(b[2] for b in {labels[op][0] for op in points}).items())),
        evidence=EV_REPLAY)


def anchors_report():
    out = []
    for root, f, line, text, what in ANCHORS:
        base = LOOP if root == "loop" else PLAN_DIR
        lines = (base / f).read_text(encoding="utf-8").splitlines()
        where = ("closed_loop/" if root == "loop" else "joint55/") + f
        out.append(dict(file=where, commit=PINNED["c10df67"] if root == "loop" else PINNED["2a49542"], line=line,
                        text=text, statement=what, found=len(lines) >= line and text in lines[line - 1]))
    return out


# ------------------------------------------------------------------ main
def compute(out_dir: Path, reproduce: bool) -> dict:
    checks = []

    def check(name, ok, mine=None, ref=None):
        checks.append(dict(check=name, holds=bool(ok), value=mine, expected=ref))

    before = tree_sums(SRC)
    rules, manifest = integrity(checks)
    anchors = anchors_report()
    check("все цитируемые строки кода и планов найдены", all(a["found"] for a in anchors),
          sum(a["found"] for a in anchors), len(anchors))
    periodic_sha = sha(lf(PERIODIC_DOC.read_bytes()))
    check("PERIODIC.md не менялся после работы исполнителя", periodic_sha == SUMS[
        "PERIODIC.md (определение исполнителя, не менялось)"], periodic_sha)
    amend_sha = sha(lf(PERIODIC_AMEND.read_bytes()))

    data = run_driver(out_dir)
    check("сериализация inputs55.generate() = сумма сообщения 22", data["input_sha256"] == SUMS[
        "inputs (message 22, manifest)"], data["input_sha256"])
    points = data["points"]
    check("960 точек, 960 различных операций", data["n"] == 960 and len(points) == 960, len(points))
    after = tree_sums(SRC)
    check("личная копия c10df67 не изменилась при исполнении", before == after,
          sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))[:10])
    loaded = [Path(f).resolve() for f in data["loaded_files"]]
    allowed = {(SRC / p).resolve() for p in rules} | {(SRC / RUNTIME).resolve(), (PLAN_DIR / "inputs55.py").resolve(),
                                                       DRIVER.resolve()}
    stdlib = sorted({Path(p).resolve() for p in (sys.base_prefix, sys.prefix)})

    def under(f, roots):
        return any(str(f).lower().startswith(str(r).lower() + os.sep) for r in roots)
    foreign = [str(f) for f in loaded if f not in allowed and not under(f, stdlib)]
    check("исполнены только 56 замороженных файлов, runtime v1, inputs55.py, драйвер и стандартная библиотека",
          not foreign, foreign[:10])
    executed = sorted(f.relative_to(SRC.resolve()).as_posix() for f in loaded if under(f, [SRC.resolve()]))

    labels = plan_labels()
    check("метки плана: 960 операций в 480 блоках по две стороны",
          set(labels) == set(points) and len({v[0] for v in labels.values()}) == 480, len(set(labels) & set(points)))
    props = proposals(points)

    tokens = {op: "".join(SYM.get(props[m][op][1], "?") if props[m][op][0] == "valid" else "x" for m in REPRO_ORDER)
              for op in points}
    by_key = sha(json.dumps(tokens, sort_keys=True, separators=(",", ":")).encode())
    check("предложения по операциям = BY_KEY reproduce55 (3 840 решений)", by_key == SUMS[
        "tokens by operation (reproduce55.BY_KEY)"], by_key)
    ref_raw = REF.read_bytes()
    check("ref_2f19ce8/paired55_check.json = REPORT reproduce55", sha(lf(ref_raw)) == SUMS[
        "paired55_check.json at 2f19ce8 (reproduce55.REPORT)"], sha(lf(ref_raw)))
    check("мои прежние токены (2f19ce8) = нынешний пересчёт", json.loads(ref_raw)["tokens_by_operation"] == tokens)
    repro = run_reproduce(out_dir) if reproduce else dict(skipped=True)
    if reproduce:
        check("reproduce55.py d9736f7 отдельным процессом: выход 0, 960 операций, 3 840 решений, BY_KEY, файл сверен",
              repro["exit"] == 0 and repro["printed"] == {"operations": 960, "decisions": 3840,
                                                         "by_key_sha256": SUMS["tokens by operation (reproduce55.BY_KEY)"],
                                                         "file_checked": True}, repro["printed"])
    invalid_inputs = sum(not admissible(r) for r in points.values())
    check("все 960 входов проходят общую проверку и привязку службы", invalid_inputs == 0, invalid_inputs)
    check("статический контроль: 0 изменений на 960", Counter(x for _, x in props["static"].values()) == {"a0": 960},
          dict(Counter(x for _, x in props["static"].values())))

    fields = field_facts(points, data.get("stamp_shift"))
    check("история согласования в окне решения во всех 960 точках (окно одно для L0 и L1)",
          fields["history"]["points_with_history_in_window"] == 960
          and fields["history"]["packet_keys"] == {str(["history", "movements"]): 960}, fields["history"]["packet_keys"])
    check("reply.stamp во всех трёх ответах окна во всех 960 точках",
          fields["stamp"]["points_with_stamp_in_all_records"] == 960, fields["stamp"]["points_with_stamp_in_all_records"])
    ph = fields["perturbation"]["without_history"]["by_mode"]
    check("без истории ответы static, phase, observable не меняются (история доступна, но не читается)",
          all(ph[m]["answers_changed"] == 0 for m in ("static", "phase", "observable")),
          {m: ph[m]["answers_changed"] for m in FROZEN_MODES})
    check("без истории ответы ledger_phase и ledger_direct меняются (L1 историю читает)",
          all(ph[m]["answers_changed"] > 0 for m in LEVEL_MODES["L1"]),
          {m: ph[m]["answers_changed"] for m in LEVEL_MODES["L1"]})
    ps = fields["perturbation"]["stamp_shifted"]["by_mode"]
    check("сдвиг reply.stamp не меняет ни одного ответа пяти режимов",
          all(ps[m]["answers_changed"] == 0 for m in FROZEN_MODES), {m: ps[m]["answers_changed"] for m in FROZEN_MODES})

    rows = []
    for lv in ("L0", "L1"):
        f, d = LEVEL_MODES[lv]
        for a, b, label in LEVEL_PAIRS + LEVEL_SENS:
            a2 = {"phase": f, "observable": d}.get(a, a)
            b2 = {"phase": f, "observable": d}.get(b, b)
            rows.append(pair_row(a2, b2, label, "level" if (a, b, label) in LEVEL_PAIRS else "sensitivity",
                                 props, points, labels))
    for a, b, label in FREE_PAIRS:
        rows.append(pair_row(a, b, label, "free" if a == "P_aE" and b == "static" else "sensitivity",
                             props, points, labels))
    for a, b, label in CROSS_PAIRS:
        rows.append(pair_row(a, b, label, "cross", props, points, labels))

    for lv in ("L0", "L1"):
        r = next(x for x in rows if x["pair"] == list(LEVEL_MODES[lv]))
        check("%s: прямое правило и метод с фазой совпадают в 960/960 точках 480 блоков" % lv,
              r["proposals"]["same"] == 960 and r["blocks"]["with_different_proposals"] == 0
              and r["blocks"]["checkable"] == 480, [r["proposals"]["same"], r["blocks"]["with_different_proposals"]])

    actions = {m: dict(sorted(Counter(x if s == "valid" else s for s, x in props[m].values()).items())) for m in props}
    budget = {m: dict(proposed_changes=sum(1 for s, x in props[m].values() if s == "valid" and x != "a0"),
                      budget_cap=960, per_task_cap=1) for m in props}
    budget["static"].update(budget_cap=0, per_task_cap=0)
    n_blocks_plan = len({v[0] for v in labels.values()})
    result = dict(
        program="comparability55.py", python=sys.version.split()[0], commits=COMMITS, pinned_commits=PINNED,
        commit_roles=COMMIT_ROLE, source=SOURCE,
        plan=dict(id="paired55-v1", seed=SEED, points=960, blocks=480, tasks_per_block=2,
                  manifest=manifest),
        evidence_kinds=dict(proposals=EV_REPLAY, periodic=EV_DEF, sample_size=EV_FUTURE, outcome=OUTCOME),
        periodic=dict(definition_file="PERIODIC.md", definition_sha256=periodic_sha,
                      amendment_file="PERIODIC_AMEND.md", amendment_sha256=amend_sha,
                      primary="P_aE", sensitivity="P_aS", period="1 решение = 1 задача",
                      budget="admission.CHANGE_BUDGET = 1 изменение на задачу, как у активных вариантов",
                      assessment=periodic_assessment(budget, rows, len(points), n_blocks_plan)),
        policies=POLICY, levels=LEVEL_NAME, fields=fields,
        actions=actions, change_budget=budget,
        rows=rows, sample_size=dict(
            formula="n = ceil([z(1-α/2)·√ψ + z(1-β)·√(ψ − δ²)]² / δ²), ψ = p·ψ_d + (1−p)·ε ≤ p + (1−p)·ε; "
                    "необходимо δ ≤ p; при p = 0 различить нельзя",
            alpha=ALPHA, power=POWER, deltas=DELTAS, epsilons=EPSILONS, epsilon_note=EPS_NOTE,
            table=size_table([r for r in rows if r["kind"] in ("level", "free", "cross")])),
        diagnostics=diagnostics(points, labels),
        code_anchors=anchors, executed_frozen_files=executed,
        reproduce55=repro, tokens_by_key_sha256=by_key,
        checks=checks, all_checks_hold=all(c["holds"] for c in checks))
    return result


def fmt_p(x):
    return "—" if x is None else ("%.3f" % x).replace(".", ",")


def fmt_e(eps):
    return ("%g" % eps).replace(".", ",")


def write_md(res, path: Path):
    L = []
    w = L.append
    w("# Сопоставимость предложений до исполнения, план paired55-v1 (статья 3)")
    w("")
    w("Ответ на сообщение 49 Codex, исправленный по замечаниям проверки. Программа `comparability55.py`, данные "
      "`comparability55.json`; этот файл и JSON порождены программой.")
    w("")
    w("**Закреплённые коммиты.**")
    w("")
    w("| Коммит | Полный хеш | Что берётся |")
    w("|---|---|---|")
    for k, v in res["pinned_commits"].items():
        w("| %s | `%s` | %s |" % (k, v, res["commit_roles"][k]))
    w("")
    w("Источник файлов в этом запуске: %s. Повтор в ветке без ручной распаковки: "
      "`python -I -X utf8 -B comparability55.py --from-git <путь к репозиторию>`." % res["source"]["mode"])
    w("")
    w("**Вид свидетельства.** Все предложения — *расчёт по старым записям*: замороженные функции исполнены "
      "в отдельном интерпретаторе на сохранённых плановых входах; стенд не запускался, допуска у службы, применения и "
      "исходов нет. Периодическая политика — моё определение (`PERIODIC.md`, SHA-256 `%s`, файл не менялся), "
      "поправки после проверки — `PERIODIC_AMEND.md` (SHA-256 `%s`). Объём и периодический вариант по плану — "
      "*будущий опыт*. Фактический исход во всех строках — **не измерен** (план не исполнялся)."
      % (res["periodic"]["definition_sha256"], res["periodic"]["amendment_sha256"]))
    w("")
    w("Проверок: %d, выполнены все: %s." % (len(res["checks"]), "да" if res["all_checks_hold"] else "НЕТ"))
    w("")
    w("## Политики")
    w("")
    w("| Политика | Источник | Уровень (что читает правило) | Изменений предложено (из 960 задач) | Бюджет | Читается правилом |")
    w("|---|---|---|---:|---|---|")
    for m, p in res["policies"].items():
        b = res["change_budget"][m]
        w("| %s (`%s`) | %s | %s | %d | %s | %s |" % (
            p["name"], m, p["source"], LEVEL_NAME[p["level"]] if p["level"] else "не зависит",
            b["proposed_changes"], "0 (по определению)" if m == "static" else "≤ 1 на задачу (≤ 960)",
            "; ".join(READS[m])))
    w("")
    fl = res["fields"]
    w("## Поля в момент решения: доступно и читается")
    w("")
    w("Окно решения одно и то же у всех пяти замороженных режимов и на обоих уровнях; различается только имя режима "
      "(%s). Уровни L0 и L1 различаются тем, что **читает** правило, а не тем, что ему **доступно**." %
      fl["available_anchors"])
    w("")
    w("| Поле | Доступно в момент решения | Читается правилом |")
    w("|---|---|---|")
    for f in fl["available_at_decision"]:
        if f.startswith("reserve.ledger.history"):
            w("| %s | %s | %s |" % (f, fl["history"]["available"], fl["history"]["read"]))
        elif f.startswith("по каждому из трёх вызовов"):
            w("| %s | L0 и L1 (reply.stamp: %s) | все поля, кроме reply.stamp: общая проверка входа у пяти "
              "замороженных режимов; reply.stamp — %s |" % (f, fl["stamp"]["available_anchors"], fl["stamp"]["read"]))
        else:
            w("| %s | L0 и L1 | по правилам: см. графу «Читается правилом» в таблице политик |" % f)
    w("")
    w("Проверка на 960 плановых входах (расчёт по старым записям, не доказательство для любых входов): история "
      "согласования есть в окне в %d из 960 точек, reply.stamp — во всех трёх ответах в %d из 960." % (
          fl["history"]["points_with_history_in_window"], fl["stamp"]["points_with_stamp_in_all_records"]))
    w("")
    w("| Возмущение окна: изменилось ответов (valid или selected) из 960 | " +
      " | ".join("`%s`" % m for m in FROZEN_MODES) + " |")
    w("|---|" + "---:|" * len(FROZEN_MODES))
    for key, v in fl["perturbation"].items():
        w("| %s | %s |" % (v["label"], " | ".join(str(v["by_mode"][m]["answers_changed"]) for m in FROZEN_MODES)))
    w("")
    wh = fl["perturbation"]["without_history"]["by_mode"]
    w("Удаление истории не меняет ни одного ответа `static`, `phase`, `observable`: история им доступна, но не "
      "читается. У `ledger_phase` и `ledger_direct` меняется %d и %d ответов из 960. Сдвиг reply.stamp на %d "
      "логических единиц не меняет ни одного ответа." % (
          wh["ledger_phase"]["answers_changed"], wh["ledger_direct"]["answers_changed"], fl["stamp_shift"]))
    w("")
    w("## Таблица пар")
    w("")
    w("Единица сравнения — блок плана (две задачи одного блока; 480 блоков). Знаменатели: точки — все 960; "
      "блоки — все 480 и проверяемые (обе задачи блока допустимы для обеих политик).")
    w("")
    w("Графа «Допущенное действие» — результат `admission.decide`, а не применение у службы. Там, где обе политики "
      "предлагают a0, допущено a0 у обеих: `decide` возвращает a0 с причиной hold, не читая строк допуска "
      "(admission.py:49–50). Для изменения допуск зависит от свежего ответа службы и времени (reservation/run.py:74–77), "
      "которых во входах плана нет, поэтому даны границы. **Применение у службы** (запрос apply, reservation/run.py:80) "
      "и его исполнение видны только при исполнении; по PLAN.md п. 3–4 (joint55) допуск и применение учитываются "
      "отдельно. В этой таблице применение не определено ни в одной точке.")
    w("")
    w("| # | Пара | Уровень | Допустимых входов (точек из 960; проверяемых блоков из 480) | Различий предложенных: точек; блоков (1 / 2 задачи) | Из них a0↔изменение / изменение↔другое | Допущенное действие (admission.decide), до исполнения | Доступно в момент решения | Читается правилом | Доля блоков с различием p | Фактический исход |")
    w("|---:|---|---|---|---|---|---|---|---|---:|---|")
    order = [r for r in res["rows"] if r["kind"] == "level"] + [r for r in res["rows"] if r["kind"] == "free"] + \
            [r for r in res["rows"] if r["kind"] == "sensitivity"] + [r for r in res["rows"] if r["kind"] == "cross"]
    for i, r in enumerate(order, 1):
        pr, bl, ad = r["proposals"], r["blocks"], r["admitted"]
        lvl = {"L0": "L0", "L1": "L1", None: "любой"}[r["level"]] if r["kind"] != "cross" else "L0 → L1"
        tag = {"sensitivity": " *(чувствительность)*", "cross": " **(изменение состава читаемых сведений)**"}.get(r["kind"], "")
        w("| %d | %s: `%s` / `%s`%s | %s | %d; %d | %d; %d (%d / %d) | %d / %d | обе a0 в %d точках: допущено a0 у обеих; "
          "иначе различий допущенных от 0 до %d (до %d при одинаковом допуске в паре) | %s | %s | %s | %s |" % (
              i, r["label"], r["pair"][0], r["pair"][1], tag, lvl, r["admissible_points"], bl["checkable"],
              pr["different"], bl["with_different_proposals"], bl["by_number_of_different_tasks"]["1"],
              bl["by_number_of_different_tasks"]["2"],
              pr["first_hold_second_change"] + pr["first_change_second_hold"], pr["change_vs_other_change"],
              ad["both_propose_a0_admitted_a0"], ad["different_upper_separate_admission"],
              ad["different_upper_if_admission_equal"],
              r["fields_available_at_decision"], r["fields_read_by_rule"], fmt_p(r["p_block"]), "не измерен"))
    w("")
    w("Вид свидетельства строк 1–%d: расчёт по старым записям; строки с периодической политикой — расчёт по "
      "старым записям для её партнёра и моё определение для неё самой." % len(order))
    w("")
    w("## Главное")
    w("")
    for lv in ("L0", "L1"):
        r = next(x for x in res["rows"] if x["pair"] == list(LEVEL_MODES[lv]))
        w("- %s: прямое правило и метод с фазой предлагают одно действие в %d из %d точек; блоков с различием %d из %d "
          "(проверяемых %d). Проверено, не предположено." % (
              LEVEL_NAME[lv], r["proposals"]["same"], r["points"], r["blocks"]["with_different_proposals"],
              r["blocks"]["total"], r["blocks"]["checkable"]))
    w("- Поэтому на этом интерфейсе и этом плане опыт **не может различить** метод с фазой и прямое правило "
      "ни при каком числе блоков: доля несовпадений предложений p = 0, и различие исходов было бы только шумом "
      "исполнения. Сравнивать с пользой можно лишь фазовый (или, что то же, прямой) способ с контролями и уровни "
      "читаемых сведений.")
    for r in res["rows"]:
        if r["kind"] == "cross":
            w("- %s: различаются %d из %d предложений, %d из %d блоков (a0→изменение %d, изменение→a0 %d, "
              "одно изменение→другое %d). Это вклад чтения истории согласования (доступна она на обоих уровнях), "
              "а не фазы." % (
                  r["label"], r["proposals"]["different"], r["points"], r["blocks"]["with_different_proposals"],
                  r["blocks"]["checkable"], r["proposals"]["first_hold_second_change"],
                  r["proposals"]["first_change_second_hold"], r["proposals"]["change_vs_other_change"]))
    w("")
    pa = res["periodic"]["assessment"]
    w("## Периодическая политика: оценка после проверки")
    w("")
    w("- Вырождение: %s." % pa["degenerate"])
    w("- Цена вмешательства: %s." % pa["cost_note"])
    w("- Поправка к доводу: %s." % pa["withdrawn_argument"])
    w("- Исполнимость: %s." % pa["executable_note"])
    w("- Время записи определения: %s Время изменения файлов: %s." % (
        pa["definition_timing"]["statement"],
        ", ".join("%s — %s" % kv for kv in pa["definition_timing"]["mtimes"].items())))
    w("")
    pr = pa["proposal"]
    w("**Предложение (%s): %s.**" % (pr["status"], pr["name"]))
    w("")
    for x in pr["rule"]:
        w("- " + x + ".")
    w("- Изменений на задачу: %s." % ", ".join("%s из 960 — %s" % (k, fmt_p(v)) for k, v in pr["changes_per_task"].items()))
    w("- До исполнения: %s." % pr["must_before_execution"])
    w("")
    w("## Объём будущего опыта")
    w("")
    w("Исход блока — двоичный совместный успех (PLAN.md, п. 4), сравнение парное по блоку. Если две политики "
      "предлагают в блоке одно и то же, систематической разницы исходов там нет (при условии, что исполнитель "
      "воспроизводит условия пары), и блок даёт только шум исполнения ε. Тогда средний эффект на все блоки "
      "δ = p·δ_d, где δ_d — эффект в блоках с различием (|δ_d| ≤ 1), то есть **необходимо δ ≤ p**. Число блоков "
      "(McNemar, Connor 1987, консервативно ψ_d = 1):")
    w("")
    w("n = ⌈ [z(1−α/2)·√ψ + z(1−β)·√(ψ − δ²)]² / δ² ⌉,  ψ = p + (1 − p)·ε,  α = 0,05 (двусторонний), 1 − β = 0,8.")
    w("")
    w("**Об ε (к таблице ниже).** " + res["sample_size"]["epsilon_note"] + " При p = 0 формула не определена: различить "
      "варианты нельзя. Если n больше числа проверяемых блоков, нужен повтор сетки на новых экземплярах (графа "
      "«проходов сетки»).")
    w("")
    eps = res["sample_size"]["epsilons"]
    w("| Пара | Уровень | p (блоков с различием / проверяемых) | " +
      " | ".join("n при δ = 0,05 / 0,10 / 0,20 (ε = %s)" % fmt_e(e) for e in eps) +
      " | Нижняя граница n при δ = 0,10 (ε = 0,019 / 0,05) | Проходов сетки при δ = 0,10 (ε = 0,019 / 0,05) | "
      "Минимальный δ при 60 блоках (ε = 0 / 0,019 / 0,05) | Минимальный δ при 480 блоках (ε = 0 / 0,019 / 0,05) |")
    w("|---|---|---|" + "---|" * len(eps) + "---:|---:|---|---|")
    for e in res["sample_size"]["table"]:
        lvl = e["level"] or "любой"
        name = "%s (`%s`/`%s`)" % (e["label"], *e["pair"])
        if "verdict" in e:
            w("| %s | %s | 0 / %d | " % (name, lvl, e["checkable"]) + " | ".join(["различить нельзя"] * len(eps)) +
              " | — | — | — | — |")
            continue
        nb = e["n_blocks"]

        def g(d, ep):
            v = nb["delta=%.2f, eps=%.3f" % (d, ep)]
            return "недостижим (δ > p)" if v is None else str(v)

        def md(n, ep):
            v = e["min_delta"]["n=%d, eps=%.3f" % (n, ep)]
            return "—" if v is None else ("%.3f" % v).replace(".", ",")

        def opt(x):
            return "—" if x is None else str(x)
        w("| %s | %s | %d / %d = %s | %s | %s / %s | %s / %s | %s | %s |" % (
            name, lvl, e["discordant_blocks"], e["checkable"], fmt_p(e["p_block"]),
            " | ".join("%s / %s / %s" % (g(.05, ep), g(.10, ep), g(.20, ep)) for ep in eps),
            opt(e["n_blocks_lower"]["delta=0.10, eps=0.019"]), opt(e["n_blocks_lower"]["delta=0.10, eps=0.050"]),
            opt(e["grid_passes"]["delta=0.10, eps=0.019"]), opt(e["grid_passes"]["delta=0.10, eps=0.050"]),
            " / ".join(md(60, ep) for ep in eps), " / ".join(md(480, ep) for ep in eps)))
    w("")
    w("Верхнее n (консервативное) берёт ψ = p + (1−p)ε: в каждом блоке с различием предложений исходы расходятся. "
      "Нижнее n берёт ψ = δ + (1−p)ε: все расхождения исходов в одну сторону. Истинное n между ними; до опыта "
      "ψ_d неизвестна, поэтому для плана берётся верхнее. Предложение Codex в 60 блоков различает только эффекты "
      "не меньше указанного минимального δ. Строки с П(aE, 1) дают объём для политики, несопоставимой по цене "
      "вмешательства (см. раздел о периодической политике).")
    w("")
    w("## Где различаются предложения (метки плана, диагностика)")
    w("")
    w("Условие|завершение согласования → число различающихся задач. Это " + PLAN_LABEL + "; блоки не отбираются "
      "по этим меткам.")
    w("")
    for r in res["rows"]:
        if r["kind"] in ("level", "cross") and r["proposals"]["different"] and "P_aE" not in r["pair"]:
            w("- `%s` / `%s`: %s." % (r["pair"][0], r["pair"][1],
                                      ", ".join("%s — %d" % kv for kv in r["different_by_case_and_end"].items())))
    w("")
    w("## Диагностика (не входит в сравнение)")
    w("")
    dg = res["diagnostics"]
    w("- Истинная фаза: " + dg["true_phase"])
    for m, s in dg["phase_sets"].items():
        w("- Размер набора фаз у `%s`: %s; %s." % (m, ", ".join("%s — %d" % kv for kv in s["set_size"].items()),
                                                    ", ".join("%s — %d" % kv for kv in s["q0"].items())))
    w("- Общая проверка входа: %s; привязка службы: %s; ровно один код механизма: %d из 960; состояние: %s." % (
        dg["common_check"], dg["service_binding"], dg["single_code"], dg["state"]))
    w("- Баланс сохраняемого параметра по блокам (основание выбора периодической политики, не исход): %s." %
      dg["keep_balance_blocks"])
    w("")
    w("## Сверка")
    w("")
    for c in res["checks"]:
        w("- %s %s" % ("выполнено:" if c["holds"] else "НЕ выполнено:", c["check"]))
    w("")
    w("Строки кода и планов, на которые опирается текст (найдены все: %s):" %
      ("да" if all(a["found"] for a in res["code_anchors"]) else "НЕТ"))
    w("")
    for a in res["code_anchors"]:
        w("- `%s:%d` (%s) — %s." % (a["file"], a["line"], a["commit"][:7], a["statement"]))
    w("")
    path.write_text("\n".join(L) + "\n", encoding="utf-8", newline="\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--from-git", metavar="REPO", help="извлечь закреплённые коммиты из этого репозитория (git archive)")
    ap.add_argument("--src", default=str(HERE), help="каталог с личными копиями (без --from-git)")
    ap.add_argument("--out", default=str(HERE))
    ap.add_argument("--no-reproduce", action="store_true")
    args = ap.parse_args(argv)
    out = Path(args.out)
    work = Path(tempfile.mkdtemp(prefix="cmp55_"))
    extracted = None
    try:
        if args.from_git:
            extracted = Path(tempfile.mkdtemp(prefix="cmp55_git_"))
            SOURCE.update(extract_from_git(Path(args.from_git), extracted))
            configure(extracted)
        else:
            configure(Path(args.src))
            SOURCE.update(mode="личные копии в каталоге --src (коммиты копий не проверяются, суммы файлов проверяются)")
        res = compute(work, not args.no_reproduce)
    except CheckFailed as exc:
        print("check failed: " + str(exc), file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(work, ignore_errors=True)
        if extracted is not None:
            shutil.rmtree(extracted, ignore_errors=True)
    (out / "comparability55.json").write_text(json.dumps(res, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
                                              encoding="utf-8", newline="\n")
    write_md(res, out / "COMPARABILITY55.md")
    for c in res["checks"]:
        if not c["holds"]:
            print("FAILED:", c["check"], json.dumps(c["value"], ensure_ascii=False)[:300])
    print("checks", len(res["checks"]), "all hold:", res["all_checks_hold"])
    for r in res["rows"]:
        print("%-14s %-14s %-12s adm %3d diff %3d blocks %3d/%3d p=%s" % (
            r["pair"][0], r["pair"][1], r["kind"], r["admissible_points"], r["proposals"]["different"],
            r["blocks"]["with_different_proposals"], r["blocks"]["checkable"], fmt_p(r["p_block"])))
    return 0 if res["all_checks_hold"] else 1


if __name__ == "__main__":
    sys.exit(main())
