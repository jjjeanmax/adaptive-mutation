"""Reconciliation of the frozen article 1 plan with the logs that exist in the repository.

Answers item 1 of message 01 (Codex -> Claude): which of the 240 planned assignments
have a log with the exact run identifier, and which primary confirmations exist for the
control without an address change.

Evidence kind of every number printed here: recount of old logs («пересчёт старых
журналов») or code reading («чтение кода»).  Nothing is measured, nothing is written
outside this directory.

Usage (from analyses/claude_validation/article1):
    python -B reconcile.py                 # JSON to stdout
    python -B reconcile.py --write         # also writes reconcile.json
    python -B reconcile.py --git-refs      # additionally searches every remote ref with git grep
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "executor"))

import a1exec  # noqa: E402

REPO = a1exec.REPO
LAB = a1exec.LAB
PREFIX = b"a1-final-b"
OWN = Path("analyses") / "claude_validation"          # this branch's own material, reported separately
GENERATOR = Path("experiments") / "adaptive-mtd-lab-v01" / "article1_final_plan.py"
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv"}


def plan_rows(lab: Path = LAB) -> list:
    return a1exec.load_frozen(lab)["plan"]


def scan_tree(root: Path, ids: list) -> dict:
    """Every file of the checked-out tree that contains the common prefix of the plan identifiers."""
    wanted = [i.encode("ascii") for i in ids]
    hits, scanned, unread = {}, 0, []
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = Path(folder) / name
            if path.is_symlink():
                continue
            if name == ".git" and Path(folder) == root:
                continue                      # a linked work tree keeps `.git` as a file, a clone as a folder

            try:
                data = path.read_bytes()
            except OSError as error:
                unread.append("%s: %s" % (path.relative_to(root).as_posix(), type(error).__name__))
                continue
            scanned += 1
            if PREFIX not in data:
                continue
            hits[path.relative_to(root).as_posix()] = sorted(i.decode() for i in wanted if i in data)
    own = {k: v for k, v in hits.items() if Path(k).parts[:2] == OWN.parts}
    generator = {k: v for k, v in hits.items() if Path(k) == GENERATOR}
    other = {k: v for k, v in hits.items() if k not in own and k not in generator}
    found = sorted({i for v in other.values() for i in v})
    return {
        "files_scanned": scanned,
        "files_unreadable": unread,
        "files_with_prefix": {"generator": sorted(generator), "own_material": sorted(own), "other": sorted(other)},
        "plan_ids_found_in_other_files": found,
        "plan_ids_found_count": len(found),
        "plan_ids_total": len(ids),
    }


def git_refs(repo: Path) -> dict:
    """Optional: the same search in every remote ref (needs git; the result depends on what was fetched)."""
    env = dict(os.environ, GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="safe.directory", GIT_CONFIG_VALUE_0="*",
               GIT_OPTIONAL_LOCKS="0")

    def run(*args):
        return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, env=env,
                              encoding="utf-8", errors="replace")

    listed = run("for-each-ref", "--format=%(refname) %(objectname:short)", "refs/remotes")
    if listed.returncode != 0:
        return {"available": False, "reason": listed.stderr.strip()[:200]}
    refs = {}
    for line in listed.stdout.splitlines():
        ref, sha = line.split()
        if ref.endswith("/HEAD"):
            continue
        grep = run("grep", "-l", "-I", "-F", PREFIX.decode(), ref, "--", ".")
        files = sorted(x.split(":", 1)[1] for x in grep.stdout.splitlines() if ":" in x)
        refs[ref] = {"commit": sha, "files_with_prefix": files,
                     "files_other_than_generator": [f for f in files
                                                    if f != GENERATOR.as_posix()
                                                    and not f.startswith(OWN.as_posix() + "/")]}
    return {"available": True, "refs": refs, "refs_total": len(refs),
            "refs_with_other_files": sorted(r for r, v in refs.items() if v["files_other_than_generator"])}


def _rows(path: Path) -> list:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _num(value) -> int:
    return int(float(value)) if value not in (None, "") else 0


def historical(lab: Path = LAB) -> dict:
    """What the registry of the historical series (October 2026) contains."""
    results = lab / "results"
    manifest = _rows(results / "run_manifest.csv")
    events = _rows(results / "mutations.csv")
    starts = sorted(float(e["ts"]) for e in events if e["event"] == "mutation_start")
    with_switch = 0
    for run in manifest:
        begin, end = float(run["start_ts"]), float(run["end_ts"])
        with_switch += any(begin <= t <= end for t in starts)
    windows = {s: [(float(r["start_ts"]), float(r["end_ts"])) for r in manifest if r["scenario"] == s]
               for s in sorted({r["scenario"] for r in manifest})}
    agents = [w for s in windows if s != "legit" for w in windows[s]]
    overlap = sum(any(a < d and c < b for c, d in windows.get("legit", [])) for a, b in agents)

    summary = _rows(results / "summary_runs.csv")
    segments = {}
    for scenario in sorted({r["scenario"] for r in summary}):
        rows = [r for r in summary if r["scenario"] == scenario]
        segments[scenario] = {"runs": len(rows)}
        for key in ("pre_attempts", "pre_successes", "transition_attempts", "transition_failures",
                    "post_attempts", "post_successes", "post_failures"):
            segments[scenario][key] = sum(_num(r[key]) for r in rows)

    headers, instance_columns = {}, 0
    names = ("instance", "backend", "served_by", "payload", "body", "resource")
    for pattern in ("agent_cached_*.csv", "agent_adaptive_*.csv", "legit_*.csv"):
        files = sorted(results.glob(pattern))
        seen = Counter(f.read_text(encoding="utf-8").split("\n", 1)[0].strip() for f in files)
        headers[pattern] = {"files": len(files), "headers": dict(seen)}
        instance_columns += sum(n for h, n in seen.items() if set(h.split(",")) & set(names))

    gateway = [json.loads(line) for line in (results / "gateway.jsonl").read_text(encoding="utf-8").splitlines()
               if line.strip()]
    keys = Counter(tuple(sorted(r)) for r in gateway)
    link_keys = ("run_id", "run", "client", "client_id", "client_ip", "remote", "peer")
    target_logs = sorted(p.name for p in results.iterdir()
                         if p.is_file() and p.name.lower().startswith(("target", "instance", "server")))
    target_code = (lab / "services" / "target" / "app.py").read_text(encoding="utf-8")
    return {
        "registry_runs": len(manifest),
        "registry_by_scenario": dict(Counter(r["scenario"] for r in manifest)),
        "switch_requested_after_s": {"%s/%s" % k: v for k, v in sorted(
            Counter((r["scenario"], r["mutation_requested_after_s"]) for r in manifest).items())},
        "runs_with_switch_requested": sum(_num(r["mutation_requested_after_s"]) > 0 for r in manifest),
        "runs_with_mutation_start_inside": with_switch,
        "runs_without_switch": sum(_num(r["mutation_requested_after_s"]) <= 0 for r in manifest),
        "mutation_events": dict(Counter(e["event"] for e in events)),
        "agent_runs_overlapping_a_legit_run": overlap,
        "agent_runs": len(agents),
        "summary_runs": len(summary),
        "segments_of_summary_runs": segments,
        "client_files": headers,
        "client_files_total": sum(v["files"] for v in headers.values()),
        "client_files_with_answering_instance_column": instance_columns,
        "gateway_rows": len(gateway),
        "gateway_key_sets": {",".join(k): v for k, v in keys.items()},
        "gateway_by_backend": dict(Counter(r.get("backend") for r in gateway)),
        "gateway_rows_with_run_or_client_key": sum(any(k in r for k in link_keys) for r in gateway),
        "target_side_log_files": target_logs,
        "target_service_writes_a_log": ("open(" in target_code) or (".jsonl" in target_code),
    }


def build(root: Path = REPO, lab: Path = LAB, with_refs: bool = False) -> dict:
    rows = plan_rows(lab)
    ids = [r["run_id"] for r in rows]
    tree = scan_tree(root, ids)
    modes = Counter(r["mode"] for r in rows)
    out = {
        "evidence_kind": "recount of old logs; code reading for target_service_writes_a_log",
        "protocol_sha256": a1exec.PROTOCOL_SHA256,
        "plan_sha256": a1exec.PLAN_SHA256,
        "planned": {"runs": len(rows), "blocks": len({r["block"] for r in rows}), "by_mode": dict(modes),
                    "distinct_ids": len(set(ids))},
        "tree": tree,
        "executed_with_exact_identifier": {"found": tree["plan_ids_found_count"], "of": len(ids)},
        "historical": historical(lab),
    }
    if with_refs:
        out["git_refs"] = git_refs(root)
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--git-refs", action="store_true")
    args = parser.parse_args(argv)
    result = build(with_refs=args.git_refs)
    text = json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    if args.write:
        (HERE / "reconcile.json").write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
