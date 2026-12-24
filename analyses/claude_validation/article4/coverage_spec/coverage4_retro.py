"""Article 4, retrospective joint coverage at a declared unit of independence; task and background apart.

Evidence kind of every number: recomputation of old logs ("расчёт по старым записям"), RETROSPECTIVE:
the archives r01-r08 were studied before (analyses/claude_validation/article4), and prog/explore.py printed
the refusal kinds and probe outcomes per series before DEFINITIONS_BEFORE_RETRO.md was written (see NOTES.md).
Standard library only; the archives are read as data (zip + gzip + json), no code of the lab is imported or run.

Pinned inputs (also written into the output JSON):
    lab archives r01-r08 and plan files   commit 4a16641f3692aac334e612da0b4552c394bad690
                                          (tip of origin/article4-external-analysis-v0.2)
                                          experiments/article4-service-constraints-lab-v04/
    windows.csv of article 4              commit c75cb8d25f8758716376cc8af29467f371db348b
                                          analyses/claude_validation/article4/data/windows.csv
                                          (blob 22b54015fa91564cd8175578c4916c474f8cd2c8; unchanged up to ef1fc85b)

Two ways to run (identical output):
    python -I -X utf8 -B coverage4_retro.py --from-git <repository> --out coverage4_retro.json
        extracts the pinned commits with `git archive` into a temporary directory, checks the commit and
        blob ids, computes, and removes the temporary directory.  If the repository is on a file system
        without ownership (exFAT), give git the safe.directory override in the environment
        (GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0='*').
    python -I -X utf8 -B coverage4_retro.py --lab <dir with experiments/article4-service-constraints-lab-v04>
        --windows <article4/data/windows.csv> --out coverage4_retro.json
"""
import argparse
import csv
import gzip
import hashlib
import json
import math
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

LAB_COMMIT = "4a16641f3692aac334e612da0b4552c394bad690"
LAB_PATH = "experiments/article4-service-constraints-lab-v04"
WINDOWS_COMMIT = "c75cb8d25f8758716376cc8af29467f371db348b"
WINDOWS_PATH = "analyses/claude_validation/article4/data/windows.csv"
WINDOWS_BLOB = "22b54015fa91564cd8175578c4916c474f8cd2c8"

# r08 has its own plan.json, but it declares "unchanged_measurement_design": r07/plan.json; the prefix length
# is therefore read from r07/plan.json for r08.
ARCHIVES = {
    "r01": ("evidence_20261213.zip", "data/", "plan.json"),
    "r02": ("r02/evidence_r02_20261213.zip", "data/", "r02/plan.json"),
    "r03": ("r03/evidence_r03_20261213.zip", "data/", "r03/plan.json"),
    "r04": ("r04/evidence_r04_20261213.zip", "data/", "r04/plan.json"),
    "r05": ("r05/evidence_r05_20261214.zip", "r05/data/", "r05/plan.json"),
    "r06": ("r06/evidence_r06_20261214.zip", "r06/data/", "r06/plan.json"),
    "r07": ("r07/evidence_r07_20261214.zip", "r07/data/", "r07/plan.json"),
    "r08": ("r08/evidence.zip", "data/", "r07/plan.json"),
}
BOOT = {"r01": "A", "r02": "A", "r03": "A", "r04": "B", "r05": "B", "r06": "B", "r07": "B", "r08": "CI"}
PATTERN = re.compile(r"(?:cycle(\d\d)/)?(pilot|calibration|qualification|evaluation)/episode-(\d+)\.json\.gz$")


# ---- exact Student quantile (no step table) -------------------------------------------------------------
def _betacf(a, b, x):
    tiny, qab, qap, qam = 1e-300, a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    d = 1.0 / (d if abs(d) > tiny else tiny)
    h = d
    for m in range(1, 400):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        d = 1.0 / (d if abs(d) > tiny else tiny)
        c = 1.0 + aa / c
        c = c if abs(c) > tiny else tiny
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        d = 1.0 / (d if abs(d) > tiny else tiny)
        c = 1.0 + aa / c
        c = c if abs(c) > tiny else tiny
        de = d * c
        h *= de
        if abs(de - 1.0) < 1e-15:
            break
    return h


def betainc(a, b, x):
    """Regularized incomplete beta I_x(a, b)."""
    if x <= 0:
        return 0.0
    if x >= 1:
        return 1.0
    lb = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log1p(-x)
    if x < (a + 1) / (a + b + 2):
        return math.exp(lb) * _betacf(a, b, x) / a
    return 1.0 - math.exp(lb) * _betacf(b, a, 1 - x) / b


def t_cdf(t, df):
    p = 0.5 * betainc(df / 2, 0.5, df / (df + t * t))
    return 1 - p if t > 0 else p


def t_quantile(p, df):
    lo, hi = 0.0, 1000.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if t_cdf(mid, df) < p:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def t975(df):
    return t_quantile(0.975, df)


def r(x, d=4):
    return None if x is None else round(x, d)


# ---- inputs ------------------------------------------------------------------------------------------------
def _git(repo, *args, binary=False):
    cmd = ["git", "-C", str(repo), "-c", "core.longpaths=true", *args]
    out = subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return out.stdout if binary else out.stdout.decode("utf-8").strip()


def git_extract(repo, commit, paths, dest):
    """git archive <commit> -- <paths> into dest; tar members pass the 'data' extraction filter."""
    full = _git(repo, "rev-parse", "--verify", commit + "^{commit}")
    if full != commit:
        raise SystemExit(f"pinned commit {commit} resolves to {full}")
    Path(dest).mkdir(parents=True, exist_ok=True)
    tmp_tar = Path(dest) / ".archive.tar"
    tmp_tar.write_bytes(_git(repo, "archive", "--format=tar", commit, "--", *paths, binary=True))
    with tarfile.open(tmp_tar) as t:
        t.extractall(dest, filter="data")
    tmp_tar.unlink()


def from_git(repo, tmp):
    lab_paths = sorted({f"{LAB_PATH}/{a}" for a, _, _ in ARCHIVES.values()} |
                       {f"{LAB_PATH}/{p}" for _, _, p in ARCHIVES.values()})
    blob = _git(repo, "rev-parse", f"{WINDOWS_COMMIT}:{WINDOWS_PATH}")
    if blob != WINDOWS_BLOB:
        raise SystemExit(f"windows.csv blob {blob} differs from the pinned {WINDOWS_BLOB}")
    git_extract(repo, LAB_COMMIT, lab_paths, Path(tmp) / "lab")
    git_extract(repo, WINDOWS_COMMIT, [WINDOWS_PATH], Path(tmp) / "win")
    return Path(tmp) / "lab" / LAB_PATH, Path(tmp) / "win" / WINDOWS_PATH


def sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def windows(lab):
    for series, (archive, prefix, plan_file) in ARCHIVES.items():
        plan = json.loads((lab / plan_file).read_text(encoding="utf-8"))
        npre = plan["prefix_operations"]
        with zipfile.ZipFile(lab / archive) as z:
            names = sorted(n for n in z.namelist() if n.startswith(prefix) and PATTERN.search(n))
            for name in names:
                cyc, stage, idx = PATTERN.search(name).groups()
                rec = json.loads(gzip.decompress(z.read(name)))
                yield series, int(cyc or 0), stage, int(idx), npre, rec


def endpoint_of(x):
    return tuple(x) if isinstance(x, list) else x


# ---- one window ----------------------------------------------------------------------------------------
def one(series, cycle, stage, idx, npre, rec):
    spec = rec["spec"]
    ops = rec["operations"]
    after = [o for o in ops if o["index"] >= npre]
    failed = [o for o in after if not o["success"]]
    init = (rec.get("initial_directory") or {}).get("body") or {}
    old_ep = (init.get("host"), init.get("port"))
    old_desc = init.get("descriptor")
    mut = rec.get("mutation") or {}
    new_ep = (mut.get("host"), mut.get("port"))
    new_desc = mut.get("descriptor")
    m0 = mut.get("mutation_start_ns")
    kinds = Counter()
    info = Counter()        # which information the refused /document call used
    own_dir_not_ready = 0   # the operation's own directory call returned ready: false
    doc_not_ready = 0       # the refused /document answer itself says ready: false
    after_mut = 0
    for o in failed:
        kinds[f"{o.get('status')}|{o.get('error')}"] += 1
        calls = o.get("calls", [])
        docs = [c for c in calls if c.get("path") == "/document"]
        dirs = [c for c in calls if c.get("path") == "/directory"]
        if docs:
            c = docs[-1]
            ep, de = endpoint_of(c.get("endpoint")), c.get("descriptor")
            # BOTH the address and the descriptor must be the pre-decision ones (with OR the test is always
            # true: aS keeps the address, aE keeps the descriptor)
            if ep == old_ep and de == old_desc:
                info["both_old"] += 1
            elif ep == new_ep and de == new_desc:
                info["both_new"] += 1
            else:
                info["mixed"] += 1
            if (c.get("body") or {}).get("ready") is False:
                doc_not_ready += 1
        else:
            info["no_document_call"] += 1
        if dirs and (dirs[-1].get("body") or {}).get("ready") is False:
            own_dir_not_ready += 1
        if m0 is not None and o["end_ns"] >= m0:
            after_mut += 1
    p = rec.get("probe") or {}
    new = p.get("new") or {}
    rd = rec.get("readiness") or {}
    first = p.get("old") or {}
    probe_after_ready = None
    if rd.get("ready_ns") is not None and first.get("start_ns") is not None:
        probe_after_ready = first["start_ns"] - rd["ready_ns"]
    X, U, b = rec["X"], rec.get("forecast"), rec["limits"]
    return dict(
        series=series, cycle=cycle, stage=stage, index=idx, id=rec["id"], policy=spec.get("policy"),
        action=rec["action"], block=spec.get("block"), delay=(rec.get("disturbance") or {}).get("applied_delay_s", 0.0),
        X=X, U=U, b=b,
        bg_after=len(after), bg_failed=len(failed), bg_failed_info=dict(info),
        bg_failed_own_directory_not_ready=own_dir_not_ready, bg_failed_document_not_ready=doc_not_ready,
        bg_failed_after_mutation_start=after_mut, bg_fail_kinds=dict(kinds),
        task_new_ok=bool(p.get("new_success")) and bool(new.get("within_deadline")),
        task_new_success_flag=p.get("new_success"), task_old_ok=p.get("old_success"),
        task_old_expected_invalid=rec.get("expected_old_information_invalid"),
        task_resume_ms=p.get("resume_from_first_ms"), task_start_after_ready_ns=probe_after_ready,
        readiness_success=rd.get("success"))


def cover(w, js):
    return all(w["X"][j] <= w["U"][j] for j in js)


def viol_budget(w):
    x, b = w["X"], w["b"]
    return x[0] > max(b[0], 0) or any(x[j] > b[j] for j in (1, 2, 3))


def viol_flag(w):
    return any(w["X"][j] > w["b"][j] for j in range(4))


UNITS = {
    "pair_series_cycle": lambda w: f"{w['series']}c{w['cycle']}",
    "series": lambda w: w["series"],
    "environment_start": lambda w: BOOT[w["series"]],
}
PARTS = {"all_four": (0, 1, 2, 3), "background_X1_X2": (0, 1), "service_X3_X4": (2, 3)}


def clustered(rows, unit, part):
    g = defaultdict(lambda: [0, 0])
    for w in rows:
        u = UNITS[unit](w)
        g[u][1] += 1
        g[u][0] += cover(w, PARTS[part])
    shares = {u: v[0] / v[1] for u, v in g.items()}
    J = len(shares)
    k = sum(v[0] for v in g.values())
    n = sum(v[1] for v in g.values())
    out = dict(unit=unit, part=part, units=J, k=k, n=n, pooled=r(k / n) if n else None,
               per_unit={u: f"{v[0]}/{v[1]}" for u, v in sorted(g.items())},
               units_fully_covered=sum(1 for v in g.values() if v[0] == v[1]),
               min_unit_share=r(min(shares.values())) if shares else None)
    if J >= 2:
        m = sum(shares.values()) / J
        sd = math.sqrt(sum((s - m) ** 2 for s in shares.values()) / (J - 1))
        h = t975(J - 1) * sd / math.sqrt(J)
        out.update(unweighted_mean=r(m), sd_between_units=r(sd),
                   t95_interval_calc_model=[r(max(0.0, m - h)), r(min(1.0, m + h))])
    return out


def task_block(rows):
    ch = [w for w in rows if w["action"] != "a0"]
    kp = [w for w in rows if w["action"] == "a0"]
    res = sorted(w["task_resume_ms"] for w in ch if w["task_resume_ms"] is not None)
    after_ready = [w["task_start_after_ready_ns"] for w in ch if w["task_start_after_ready_ns"] is not None]

    def q(v, p):
        return r(v[min(len(v) - 1, int(p * (len(v) - 1) + 0.5))], 3) if v else None
    return dict(
        windows=len(rows), change_windows=len(ch), keep_windows=len(kp),
        task_completed_change=f"{sum(w['task_new_ok'] for w in ch)}/{len(ch)}",
        task_completed_keep=f"{sum(w['task_new_ok'] for w in kp)}/{len(kp)}",
        old_information_refused_as_expected_change=f"{sum((w['task_old_ok'] is False) and bool(w['task_old_expected_invalid']) for w in ch)}/{len(ch)}",
        old_information_expected_invalid_change=f"{sum(bool(w['task_old_expected_invalid']) for w in ch)}/{len(ch)}",
        old_information_outcome_matches_expectation_change=f"{sum(bool(w['task_old_ok']) == (not w['task_old_expected_invalid']) for w in ch)}/{len(ch)}",
        old_information_served_keep=f"{sum(bool(w['task_old_ok']) for w in kp)}/{len(kp)}",
        resume_ms_change_min_median_max=[q(res, 0), q(res, .5), q(res, 1)],
        task_started_after_readiness_change=f"{sum(1 for x in after_ready if x >= 0)}/{len(ch)} (readiness mark present in {len(after_ready)})",
        forecast_for_task="none recorded: joint coverage not defined for the task")


def refusal_information(rr):
    """Which information the refused calls used, and the readiness flag the service reported."""
    tot = Counter()
    for w in rr:
        tot.update(w["bg_failed_info"])
    n = sum(w["bg_failed"] for w in rr)
    return dict(
        refusals=n,
        sent_with_pre_decision_endpoint_and_descriptor=f"{tot['both_old']}/{n}",
        sent_with_new_endpoint_and_descriptor=f"{tot['both_new']}/{n}",
        sent_with_mixed_information=f"{tot['mixed']}/{n}",
        without_document_call=f"{tot['no_document_call']}/{n}",
        own_directory_call_returned_ready_false=f"{sum(w['bg_failed_own_directory_not_ready'] for w in rr)}/{n}",
        document_answer_says_ready_false=f"{sum(w['bg_failed_document_not_ready'] for w in rr)}/{n}",
        windows_by_pre_decision_refusals=dict(sorted(Counter(w["bg_failed_info"].get("both_old", 0) for w in rr).items())),
        windows_by_new_information_refusals=dict(sorted(Counter(w["bg_failed_info"].get("both_new", 0) for w in rr).items())))


def background_block(rows):
    ch = [w for w in rows if w["action"] != "a0"]
    kp = [w for w in rows if w["action"] == "a0"]
    kinds = Counter()
    for w in ch:
        kinds.update(w["bg_fail_kinds"])
    by_action = {}
    for a in sorted({w["action"] for w in rows}):
        rr = [w for w in rows if w["action"] == a]
        kk = Counter()
        for w in rr:
            kk.update(w["bg_fail_kinds"])
        by_action[a] = dict(windows=len(rr), with_refusal=sum(w["bg_failed"] > 0 for w in rr),
                            refusals=sum(w["bg_failed"] for w in rr),
                            windows_by_refusals=dict(sorted(Counter(w["bg_failed"] for w in rr).items())),
                            refusal_kinds=dict(kk.most_common()),
                            refusal_information=refusal_information(rr))
    return dict(
        windows=len(rows),
        limit_respected_budget_definition=f"{sum(not viol_budget(w) for w in rows)}/{len(rows)}",
        limit_respected_recorded_flag_definition=f"{sum(not viol_flag(w) for w in rows)}/{len(rows)}",
        change_windows_with_refusal=f"{sum(w['bg_failed'] > 0 for w in ch)}/{len(ch)}",
        change_windows_with_refusal_and_limit_respected=f"{sum(w['bg_failed'] > 0 and not viol_budget(w) for w in ch)}/{len(ch)}",
        keep_windows_with_refusal=f"{sum(w['bg_failed'] > 0 for w in kp)}/{len(kp)}",
        refusals_change=f"{sum(w['bg_failed'] for w in ch)}/{sum(w['bg_after'] for w in ch)}",
        refusals_keep=f"{sum(w['bg_failed'] for w in kp)}/{sum(w['bg_after'] for w in kp)}",
        refusal_information_change=refusal_information(ch),
        refusals_ending_after_mutation_start=f"{sum(w['bg_failed_after_mutation_start'] for w in ch)}/{sum(w['bg_failed'] for w in ch)}",
        refusal_kinds_change=dict(kinds.most_common()),
        error_budget_b1_values=dict(sorted(Counter(str(w["b"][0]) for w in rows).items())),
        by_action=by_action)


def coverage_block(rows, units=("pair_series_cycle", "series", "environment_start")):
    out = {}
    for sel, rr in (("all", rows), ("change", [w for w in rows if w["action"] != "a0"]),
                    ("keep", [w for w in rows if w["action"] == "a0"]),
                    ("all_without_delay_windows", [w for w in rows if not w["delay"]])):
        out[sel] = {f"{u}|{p}": clustered(rr, u, p) for u in units for p in PARTS}
    return out


def compute(lab, windows_csv):
    W = [one(*t) for t in windows(lab)]
    # cross-check with the stored window table of article 4
    table = {}
    with open(windows_csv, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            table[row["series"], row["id"]] = row
    mism = 0
    for w in W:
        t = table[w["series"], w["id"]]
        mism += t["action"] != w["action"]
        mism += sum(float(t[f"X{j+1}"]) != float(w["X"][j]) for j in range(4))
        if w["U"] is not None:
            mism += sum(float(t[f"U{j+1}"]) != float(w["U"][j]) for j in range(4))
        mism += int(t["failed_ops"]) - int(t["failed_prefix_ops"]) != w["bg_failed"]
    F = [w for w in W if w["U"] is not None and w["stage"] in ("qualification", "evaluation")]
    late = [w for w in F if w["series"] in ("r07", "r08")]
    late_ev = [w for w in late if w["stage"] == "evaluation"]
    late_q = [w for w in late if w["stage"] == "qualification"]
    all_ev = [w for w in F if w["stage"] == "evaluation"]
    change_all_stages = [w for w in W if w["action"] != "a0"]
    per_series_stage = {}
    for s in ARCHIVES:
        for st in ("pilot", "calibration", "qualification", "evaluation"):
            rr = [w for w in change_all_stages if w["series"] == s and w["stage"] == st]
            if rr:
                per_series_stage[f"{s}|{st}"] = f"{sum(w['bg_failed'] > 0 for w in rr)}/{len(rr)}"
    u3 = {s: f"{sum(float(w['U'][2]) == 100.0 for w in F if w['series'] == s)}/{sum(1 for w in F if w['series'] == s)}"
          for s in ARCHIVES}
    inputs = {"lab_commit": LAB_COMMIT, "lab_path": LAB_PATH,
              "windows_commit": WINDOWS_COMMIT, "windows_path": WINDOWS_PATH, "windows_blob": WINDOWS_BLOB,
              "sha256": {**{a: sha256(lab / a) for a, _, _ in ARCHIVES.values()},
                         **{p: sha256(lab / p) for _, _, p in ARCHIVES.values()},
                         "windows.csv": sha256(windows_csv)}}
    res = dict(
        evidence_kind="расчёт по старым записям, ретроспективно (архивы r01-r08 изучены раньше)",
        definitions="DEFINITIONS_BEFORE_RETRO.md (definitions 4-5 were written after prog/explore.py had shown refusal kinds and probe outcomes)",
        inputs=inputs,
        windows_read=len(W), windows_with_forecast_qual_eval=len(F),
        crosscheck_with_windows_csv_mismatches=mism,
        cpu_bound_U3_equal_100_windows_with_forecast_by_series=u3,
        r07_r08_evaluation=dict(background=background_block(late_ev), task=task_block(late_ev),
                                coverage=coverage_block(late_ev, ("pair_series_cycle", "series"))),
        r07_r08_qualification=dict(background=background_block(late_q), task=task_block(late_q),
                                   coverage=coverage_block(late_q, ("pair_series_cycle",))),
        r01_r08_with_forecast=dict(background=background_block(F), task=task_block(F), coverage=coverage_block(F)),
        r01_r08_evaluation=dict(background=background_block(all_ev), task=task_block(all_ev)),
        change_windows_with_refusal_by_series_stage_all_windows=per_series_stage,
        change_windows_with_refusal_all_series_all_stages=f"{sum(w['bg_failed'] > 0 for w in change_all_stages)}/{len(change_all_stages)}",
    )
    return res, len(W), len(F), mism


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-git", type=Path, metavar="REPOSITORY",
                    help="extract the pinned commits with git archive into a temporary directory")
    ap.add_argument("--lab", type=Path)
    ap.add_argument("--windows", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    tmp = None
    try:
        if a.from_git:
            if a.lab or a.windows:
                ap.error("--from-git excludes --lab and --windows")
            tmp = tempfile.mkdtemp(prefix="coverage4-")
            lab, win = from_git(a.from_git, tmp)
        else:
            if not (a.lab and a.windows):
                ap.error("give --from-git, or both --lab and --windows")
            lab, win = a.lab, a.windows
        res, nw, nf, mism = compute(lab, win)
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    a.out.write_text(json.dumps(res, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print("windows", nw, "with forecast", nf, "mismatches", mism)
    return 0


if __name__ == "__main__":
    sys.exit(main())
