"""Where exactly the quoted declarations and code lines stand. Read-only.

EVIDENCE KIND: READING OF DOCUMENTS AND OF CODE, made repeatable: every sentence
or code line quoted in README.md and CLAIMS.md of this directory is located
here by its text, and the 1-based line number is stored. Nothing is executed
and nothing is measured.

Two groups of sources:

``branch``       experiments/article5-coordination-lab-v05/ of the Article 5 branch
                 (commit b27419b, found through common/paths.py);
``closed_loop``  analyses/article_chain_20261221/closed_loop/ of this repository.

A phrase is looked up inside single lines (the documents wrap long sentences, so
the phrases are kept short). For some code lines their ORDER is the claim (for
example: the service raises its version before it compares versions); these
chains are listed under ``order``.

Usage:
    python -B declared_lines.py [--write]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
STORED = HERE / "declared_lines.json"
sys.path.insert(0, str(HERE.parents[1]))
from common import paths  # noqa: E402

BRANCH = {
    "CORE_CONTRACT.md": {
        "same_value_write_raises_revision": "Публикация даже прежнего значения повышает ревизию",
        "unselected_competitor_can_cancel": "также может отменить подготовленное решение",
        "control_method_only_for_comparison": "`_legacy_commit_for_control` предназначен только для сравнения",
        "control_keeps_registry_catalogue_slot": "единственный слот, но пропускает финальную проверку",
    },
    "README.md": {
        "both_protocols_share_slot": "Both protocols share preparation, identity checks, the execution slot",
    },
    "admission.py": {
        "one_lock": "self.lock = threading.RLock()",
        "set_fact_docstring": "even a same-value write gets a new revision",
        "control_docstring": "Uses the SAME prepared decision, identity check, catalogue and one-scope",
        "slot_in_both_variants": "A common execution slot is retained in BOTH experimental variants",
        "versions_compared": "reasons.append(\"read_versions_changed\")",
        "time_passes_under_the_lock": "time_boundary_crossed_after_validation",
    },
    "run_trial.py": {
        "change_completed": "intervention[\"completed_ns\"] = time.monotonic_ns()",
        "runner_takes_lock": "with coordinator.lock:",
        "reference_read": "record[\"reference_before_apply_ns\"] = time.monotonic_ns()",
        "commit_called": "receipt = coordinator.commit(prepared.ticket)",
        "control_called": "receipt = coordinator._legacy_commit_for_control(prepared.ticket)",
        "client_is_a_thread": "client_thread = threading.Thread(",
        "episode_file_written": "path.write_text(",
    },
    "benign_service.py": {
        "http_service_in_the_same_process": "self.server = ThreadingHTTPServer(",
    },
}
# words whose ABSENCE is the claim: file -> words; the number of lines with each word is stored
ABSENT_WORDS = {
    "admission.py": ("open(", "socket", "sqlite", "fsync", "subprocess", "pathlib", "import os"),
    "run_trial.py": ("subprocess",),
    "benign_service.py": ("subprocess",),
}
CLOSED_LOOP = {
    "fixture.py": {
        "service_age_starts": "self.started = now()",
        "planned_change_flag": "if self.job['change']:",
        "version_raised": "self.version += 1",
        "service_age": "age = now()-self.started",
        "service_compares": "if version!=self.version or age>=250_000_000:",
    },
    "collect.py": {
        "clock": "from time import perf_counter_ns as now",
        "sent": "sent=now()",
        "arrived": "arrived=now()",
    },
    "guest.py": {
        "clock": "from time import perf_counter_ns as now",
        "stamp": "stamp=now()",
    },
    "admission.py": {
        "age_limit": "MAX_AGE_NS = 250_000_000",
        "coordinator_reason_version_changed": "reason='version_changed'",
    },
    "estimate.py": {
        "coordinator_age": "age_ns=when-initial['sent']",
    },
}
# (group, file, keys...): a chain of code lines whose ORDER is the claim. Each next phrase is taken
# at its first occurrence BELOW the line found for the previous one.
CHAINS = (
    ("branch", "run_trial.py", "change_completed", "runner_takes_lock", "reference_read",
     "commit_called", "control_called"),
    ("branch", "admission.py", "control_docstring", "slot_in_both_variants", "versions_compared"),
    ("closed_loop", "fixture.py", "planned_change_flag", "version_raised", "service_age", "service_compares"),
    ("closed_loop", "collect.py", "sent", "arrived"),
)


def locate(folder: Path, table: dict) -> dict:
    found: dict = {}
    for name, needles in table.items():
        lines = (folder / name).read_text(encoding="utf-8").splitlines()
        found[name] = {"lines_in_file": len(lines)}
        for key, needle in needles.items():
            hits = [number for number, text in enumerate(lines, 1) if needle in text]
            found[name][key] = {"phrase": needle, "lines": hits,
                                "text_of_first": lines[hits[0] - 1].strip() if hits else None}
    return found


def compute() -> dict:
    result: dict = {"schema": "claude_validation.article5.declared_lines/1",
                    "evidence_kind": "reading_of_documents_and_code"}
    root = paths.article5_branch_root()
    groups = {}
    if root is None:
        result["branch"] = {"unavailable": "Article 5 branch work tree not found; set ARTICLE5_BRANCH_ROOT"}
    else:
        groups["branch"] = result["branch"] = locate(root / paths.ARTICLE5_LAB, BRANCH)
        result["branch_lines_with_words_whose_absence_is_claimed"] = {
            name: {word: sum(word in line for line in
                             (root / paths.ARTICLE5_LAB / name).read_text(encoding="utf-8").splitlines())
                   for word in words}
            for name, words in ABSENT_WORDS.items()}
        result["branch_commit"] = paths.ARTICLE5_BRANCH_COMMIT
        result["branch_folder"] = paths.ARTICLE5_LAB.as_posix()
    groups["closed_loop"] = result["closed_loop"] = locate(paths.CLOSED_LOOP, CLOSED_LOOP)
    result["closed_loop_folder"] = paths.CLOSED_LOOP.relative_to(paths.REPO_ROOT).as_posix()

    phrases = [(group, name, key, entry) for group, files in groups.items() for name, keys in files.items()
               for key, entry in keys.items() if key != "lines_in_file"]
    result["phrases_looked_up"] = len(phrases)
    result["phrases_found"] = sum(bool(entry["lines"]) for _, _, _, entry in phrases)
    result["phrases_not_found"] = [f"{group}:{name}:{key}" for group, name, key, entry in phrases if not entry["lines"]]
    chains = []
    for group, name, *keys in CHAINS:
        if group not in groups:
            continue
        resolved, previous = [], 0
        for key in keys:
            below = [number for number in groups[group][name][key]["lines"] if number > previous]
            resolved.append(below[0] if below else None)
            if not below:
                break
            previous = below[0]
        chains.append({"file": f"{group}:{name}", "phrases_in_order": keys, "lines": resolved,
                       "holds": None not in resolved and len(resolved) == len(keys)})
    result["order"] = chains
    result["order_chains"] = len(chains)
    result["order_chains_that_hold"] = sum(row["holds"] for row in chains)
    # In which closed_loop programs does the reason string 'version_changed' occur at all?
    result["closed_loop_py_files_with_the_string_version_changed"] = sorted(
        path.name for path in paths.CLOSED_LOOP.glob("*.py")
        if "version_changed" in path.read_text(encoding="utf-8"))
    return result


def stored_form(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="rewrite declared_lines.json")
    args = parser.parse_args(argv)
    result = compute()
    if args.write:
        STORED.write_text(stored_form(result), encoding="utf-8", newline="\n")
    for group in ("branch", "closed_loop"):
        if "unavailable" in result[group]:
            print(group, result[group]["unavailable"])
            continue
        for name, keys in result[group].items():
            for key, entry in keys.items():
                if key != "lines_in_file":
                    print(f"{group}:{name}:{key}: lines {entry['lines']}  {entry['text_of_first']}")
    print("phrases found:", result["phrases_found"], "of", result["phrases_looked_up"], result["phrases_not_found"])
    for row in result["order"]:
        print("order", row["file"], dict(zip(row["phrases_in_order"], row["lines"])), "holds" if row["holds"] else "FAILS")
    print("order chains that hold:", result["order_chains_that_hold"], "of", result["order_chains"])
    print("lines with words whose absence is claimed:", result.get("branch_lines_with_words_whose_absence_is_claimed"))
    print("'version_changed' occurs in:", result["closed_loop_py_files_with_the_string_version_changed"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
