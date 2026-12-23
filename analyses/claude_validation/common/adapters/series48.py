"""Read-only adapter for the closed-loop series ledger48 and disagreement48 of Codex.

Evidence kind of every produced record: recount of old logs («пересчёт старых журналов»).
Nothing is measured, nothing is written, no code of the measured system is imported.

Why a separate adapter.  In both series the first row of ``recorder.jsonl`` is
``{"snapshot": ..., "stock": ...}``: the recipient's announcement of its stock ledger, written
before the source is started and without an identity.  ``closed_loop.py`` of this directory and
``traceability.episodes`` index every journal row by ``row["identity"]`` and stop with KeyError on
that row.  The old adapter stays unchanged; this one keeps the head row apart and gives the rest
of the archive in the shapes the shared code expects.

Two corrections against the shared readers:

* stub answers are recognised by the data, ``answer["mechanism"] is None``, and not by the policy
  name.  In ledger48 the stub of ``ledger_direct`` carries ``policy = ledger_direct`` and
  ``reason = observable`` (ledger48/observer.py line 59-60), so the test of article3/paired.py
  (``mechanism is None and reason == policy``) and ``traceability.is_placeholder`` (policy name
  ``static`` or ``observable``) both take it for an estimator answer;
* the mode names mean different rules in the two series (disagreement48/run.py line 10, README
  of disagreement48 line 9): ``RULES`` below names the rule of every mode in every series, and
  every number derived from these records must carry series, mode and rule.

Usage (inside the validation code)::

    from common.adapters import series48 as S
    folder = S.locate("ledger48")           # None if the series is absent
    loaded = S.load(folder)
    records = S.to_records(loaded, "strict")
"""
from __future__ import annotations

import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from .. import paths

_CV = Path(__file__).resolve().parents[2]
if str(_CV / "article3") not in sys.path:
    sys.path.insert(0, str(_CV / "article3"))
import paired as PA  # noqa: E402  (article3/paired.py, read-only use)

NAMES = ("ledger48", "disagreement48")
MODES = ("static", "phase", "observable", "ledger_phase", "ledger_direct")
CONTROL = "static"
REPO_FOLDER = "analyses/article_chain_20261221/closed_loop/{name}/observed"

# The rule each mode name means in each series (code reading: ledger48/observer.py estimate,
# contrast26/run.py estimate, disagreement48/run.py ARMS and estimate).
RULES = {
    "ledger48": {
        "static": "control: configuration kept, estimator not called",
        "phase": "assignment only; estimator answer (phase set) decides",
        "observable": "assignment only; direct rule, estimator not called",
        "ledger_phase": "ledger priority (shortage in the stock ledger replaces the assignment); estimator answer decides",
        "ledger_direct": "ledger priority; direct rule, estimator not called",
    },
    "disagreement48": {
        "static": "control: configuration kept, estimator not called",
        "phase": "ledger priority (rule of ledger48 ledger_phase); estimator answer decides",
        "observable": "ledger priority (rule of ledger48 ledger_direct); direct rule, estimator not called",
        "ledger_phase": "contradiction check: assignment and ledger disagree -> assignment removed, both roles kept; "
                        "otherwise ledger priority; estimator answer decides",
        "ledger_direct": "contradiction check; direct rule, estimator not called",
    },
}
# Short rule names for tables.
RULE_SHORT = {
    "ledger48": {"static": "control", "phase": "assignment only / estimator",
                 "observable": "assignment only / direct", "ledger_phase": "ledger priority / estimator",
                 "ledger_direct": "ledger priority / direct"},
    "disagreement48": {"static": "control", "phase": "ledger priority / estimator",
                       "observable": "ledger priority / direct",
                       "ledger_phase": "contradiction check / estimator",
                       "ledger_direct": "contradiction check / direct"},
}
ESTIMATOR_FILE = {"ledger48": "ledger48/observer.py", "disagreement48": "disagreement48/run.py"}
STUB_TEST = "answer.mechanism is None (data test)"


def locate(name: str) -> Path | None:
    """Folder ``<series>/observed`` (read-only) or None when the series is absent."""
    root = paths.closed_loop_series(name)
    if root is None:
        return None
    folder = root / "observed"
    return folder if (folder / "index.json").is_file() else None


def is_stub(answer: dict) -> bool:
    """A record on the place of an estimator answer that the estimator did not produce."""
    return answer.get("mechanism") is None


def old_name_test(answer: dict) -> bool:
    """The stub test of article3/paired.py, kept only to show where it fails."""
    return answer.get("mechanism") is None and answer.get("reason") == answer.get("policy")


def _lines(path: Path) -> list:
    with open(path, "rb") as stream:
        return [(number, json.loads(line)) for number, line in enumerate(stream, 1) if line.strip()]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load(folder: Path) -> dict[str, Any]:
    """Read one archive into memory.  Nothing is modified."""
    folder = Path(folder)
    name = folder.parent.name
    series = PA.read_series(folder, "reserve")
    recorder = _lines(folder / "recorder.jsonl")
    head = [(n, row) for n, row in recorder if "identity" not in row]
    truth = _lines(folder / "truth.jsonl")
    issued = _lines(folder / "issued.jsonl")
    archive = {
        "truth": truth,
        "source": [(n, r) for n, r in _lines(folder / "source.jsonl")],
        "service": _lines(folder / "service.jsonl"),
        "recorder": [(n, r) for n, r in recorder if "identity" in r],
        "calls": _lines(folder / "calls.jsonl"),
        "estimates": [(n, r, "issued.jsonl") for n, r in issued if "answer" in r],
        "decisions": [(n, r, "issued.jsonl") for n, r in issued if "entry" in r],
    }
    return {
        "name": name, "folder": folder, "repo_folder": REPO_FOLDER.format(name=name),
        "series": series, "archive": archive,
        "head_rows": head,
        "seed_row": [row for _, row in truth if "identity" not in row],
        "allocation": json.loads((folder / "allocation.json").read_bytes()),
        "public": json.loads((folder / "public.json").read_bytes()),
        "frozen": json.loads((folder / "frozen.json").read_bytes()),
        "index": json.loads((folder / "index.json").read_bytes()),
    }


def episodes(loaded: dict) -> list:
    """Same shape as traceability.episodes: journals joined by the operation identifier only."""
    archive = loaded["archive"]
    by = defaultdict(lambda: defaultdict(list))
    for line, row in archive["source"]:
        if "identity" in row:
            by[row["identity"]["operation"]]["source:" + row["kind"]].append((line, row))
    for stem in ("service", "recorder"):
        for line, row in archive[stem]:
            by[row["identity"]["operation"]][stem + ":" + row["kind"]].append((line, row))
    for line, row in archive["calls"]:
        reply = row["reply"]
        by[reply["identity"]["operation"]]["call:" + row["peer"] + ":" + reply["kind"]].append((line, row))
    for line, row, file in archive["estimates"]:
        by[row["identity"]["operation"]]["estimate"].append((line, row, file))
    for line, row, file in archive["decisions"]:
        by[row["identity"]["operation"]]["decision"].append((line, row, file))
    return [{"line": line, "plan": plan, "rows": by[plan["identity"]["operation"]]}
            for line, plan in archive["truth"] if "identity" in plan]


def to_records(loaded: dict, norm: str = "strict") -> list:
    """Records of claude_validation.record/1 for one series.

    The records are those of article3/paired.py (same block, outcome and norm conventions), with
    three changes in the estimate payload: the stub flag is the data test, the rule of the mode in
    this series is named, and the stock-ledger statement that reached the estimator is described
    (present or hidden; which source decided, field ``evidence`` of the answer).
    """
    name = loaded["name"]
    records = PA.to_records(loaded["series"], norm, estimator_file=ESTIMATOR_FILE[name])
    by_n = {episode["n"]: episode for episode in loaded["series"]["episodes"]}
    for record in records:
        if record["kind"] == "estimate":
            episode = by_n[record["ids"]["episode_id"]]
            answer = episode["estimates"][0][1]["answer"]
            reserve = episode["calls"].get("reserve", [])
            ledger = reserve[0][1]["reply"]["answer"].get("ledger") if reserve else None
            payload = record["payload"]
            payload["not_an_estimator_answer"] = is_stub(answer)
            payload["stub_test"] = STUB_TEST
            payload["mode_rule"] = RULES[name][answer.get("policy")] if answer.get("policy") in RULES[name] else None
            payload["deciding_source"] = answer.get("evidence")
            payload["ledger_statement"] = None if not reserve else ("hidden" if ledger is None else "present")
        elif record["kind"] == "assignment":
            record["payload"]["mode_rule"] = RULES[name].get(record["payload"]["policy"])
    return records
