"""Article 4: when can the cost forecasts be trusted?

Evidence kind of every number produced here: recomputation of old logs
(data/windows.csv, built by extract.py from the raw archives of series
r01-r08, and the primary records of the third closed-loop pilot).  There is
no new measurement and no simulated outcome in this file.

    python -B reliability.py            # verify result.json and TABLES.md
    python -B reliability.py --write    # rebuild them
"""
import csv
import datetime
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

import bounds as B
import pilot3

HERE = Path(__file__).resolve().parent
TABLE = HERE / "data" / "windows.csv"
RESULT = HERE / "result.json"
TABLES = HERE / "TABLES.md"
NUMERIC = ("prescribed_delay_s", "applied_delay_s") + tuple(
    f"{p}{j}" for p in ("X", "R", "U", "b", "ref") for j in "1234")
INTEGER = ("cycle", "index", "seq", "rate", "spent_errors", "planned_ops", "failed_ops",
           "failed_prefix_ops", "deadline_failed_ops")
ORDER = ("r01", "r02", "r03", "r04", "r05", "r06", "r07", "r08")
MARGIN = 0.5                      # fixed in advance; sensitivity below
MARGINS = (0.25, 0.5, 1.0, 2.0)
LEVELS = (0.90, 0.95)


def load(path=TABLE):
    out = []
    with open(path, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            for k in NUMERIC:
                r[k] = float(r[k]) if r[k] != "" else None
            for k in INTEGER:
                r[k] = int(r[k]) if r[k] != "" else None
            r["X"] = [r[f"X{j}"] for j in "1234"]
            r["b"] = [r[f"b{j}"] for j in "1234"]
            r["U"] = [r[f"U{j}"] for j in "1234"] if r["U1"] is not None else None
            r["ref"] = [r[f"ref{j}"] for j in "1234"] if r["ref1"] is not None else None
            r["disturbed"] = bool(r["applied_delay_s"])
            r["key"] = (ORDER.index(r["series"]), r["seq"])
            out.append(r)
    out.sort(key=lambda r: r["key"])
    return out


# ------------------------------------------------------------------ small helpers

def quantile(values, p):
    v = sorted(values)
    if not v:
        return None
    h = (len(v) - 1) * p
    lo, hi = math.floor(h), math.ceil(h)
    return v[lo] + (v[hi] - v[lo]) * (h - lo)


def five(values):
    if not values:
        return None
    return [rnd(quantile(values, p)) for p in (0, .25, .5, .75, 1)]


def rnd(x, digits=6):
    if x is None or isinstance(x, (int, str)):
        return x
    if math.isinf(x):
        return "inf"
    return float(f"{x:.{digits}g}")


def share(k, n):
    """Exact counts with the exact binomial limits next to them."""
    lo, hi = B.clopper_pearson(k, n) if n else (0.0, 1.0)
    return dict(k=k, n=n, cp95=[rnd(lo, 4), rnd(hi, 4)], lower95=rnd(B.cp_lower(k, n), 4) if n else 0.0)


def violated(w):
    """Service norm of the window is broken by what happened after the decision.

    Errors: new errors exceed the residual budget (when the budget was already
    exhausted before the decision, any new error counts).  Other components:
    the observed value exceeds its limit.
    """
    x, b = w["X"], w["b"]
    return x[0] > max(b[0], 0) or any(x[j] > b[j] for j in (1, 2, 3))


def admitted(u, w):
    return all(math.isfinite(u[j]) and u[j] <= w["b"][j] for j in range(4))


def score(pairs):
    """pairs: (window, bound).  All assigned windows stay in the denominator."""
    n = len(pairs)
    cover = [0] * 4
    joint = multi = infinite = finite_joint = 0
    ratios, excess, excess_ratio = ([[] for _ in range(4)] for _ in range(3))
    table = Counter()
    disturbed = disturbed_exceeded = 0
    for w, u in pairs:
        x = w["X"]
        over = [x[j] > u[j] for j in range(4)]
        unbounded = any(math.isinf(v) for v in u)
        infinite += unbounded
        finite_joint += (not unbounded) and not any(over)
        for j in range(4):
            cover[j] += not over[j]
            if x[j] > 0 and math.isfinite(u[j]):
                ratios[j].append(u[j] / x[j])
            if over[j]:
                excess[j].append(x[j] - u[j])
                if u[j] > 0:
                    excess_ratio[j].append(x[j] / u[j])
        joint += not any(over)
        multi += sum(over) >= 2
        disturbed += w["disturbed"]
        disturbed_exceeded += w["disturbed"] and any(over)
        kind = "keep" if w["action"] == "a0" else "change"
        ok, bad = admitted(u, w), violated(w)
        table[kind, "windows"] += 1
        table[kind, "admitted"] += ok
        table[kind, "violated"] += bad
        table[kind, "admitted_violated"] += ok and bad
        table[kind, "forbidden_harmless"] += (not ok) and not bad
        table[kind, "forbidden_violated"] += (not ok) and bad
    return dict(
        windows=n, no_finite_bound=infinite,
        covered={m: share(cover[j], n) for j, m in enumerate(B.METRICS)},
        covered_all_four=share(joint, n), covered_all_four_finite_bound=share(finite_joint, n - infinite),
        exceeded_two_or_more=multi,
        disturbed_windows=disturbed, disturbed_exceeded=disturbed_exceeded,
        bound_over_observed={m: dict(n=len(ratios[j]), quantiles=five(ratios[j]))
                             for j, m in enumerate(B.METRICS)},
        exceedance_size={m: dict(n=len(excess[j]), median=rnd(quantile(excess[j], .5)),
                                 max=rnd(max(excess[j]) if excess[j] else None),
                                 max_observed_over_bound=rnd(max(excess_ratio[j]) if excess_ratio[j] else None))
                         for j, m in enumerate(B.METRICS)},
        admission={kind: {k: table[kind, k] for k in ("windows", "admitted", "violated", "admitted_violated",
                                                    "forbidden_harmless", "forbidden_violated")}
                   for kind in ("change", "keep")})


def slim(s):
    """Per-split record without the quantile detail (kept for the pooled groups)."""
    out = {k: v for k, v in s.items() if k not in ("bound_over_observed", "exceedance_size", "covered")}
    out["covered_windows"] = {m: v["k"] for m, v in s["covered"].items()}
    return out


# ------------------------------------------------------------------ 1. inventory

def seconds(stamp):
    return datetime.datetime.fromisoformat(stamp).timestamp()


def forecast_age(rows):
    """Seconds from the last calibration window of a cycle to its later windows: [min, max]."""
    ages = []
    for cycle in sorted({w["cycle"] for w in rows}):
        cal = [seconds(w["utc_completed"]) for w in rows if w["cycle"] == cycle and w["stage"] == "calibration"]
        use = [seconds(w["utc_completed"]) for w in rows
               if w["cycle"] == cycle and w["stage"] in ("qualification", "evaluation")]
        if cal and use:
            ages += [min(use) - max(cal), max(use) - max(cal)]
    return [rnd(min(ages), 4), rnd(max(ages), 4)] if ages else None


def inventory(W):
    out = {}
    for s in ORDER:
        rows = [w for w in W if w["series"] == s]
        cal = [w for w in rows if w["stage"] == "calibration"]
        groups = Counter((w["cycle"], w["load"], w["action"]) for w in cal)
        out[s] = dict(
            windows=len(rows), env=rows[0]["env"],
            by_stage=dict(Counter(w["stage"] for w in rows)),
            loads_ops_per_s=sorted({w["rate"] for w in rows}),
            actions=dict(Counter(w["action"] for w in rows if w["stage"] != "pilot")),
            policies=dict(Counter(w["policy"] for w in rows if w["stage"] == "evaluation")),
            limits_without_spent=sorted({(w["b"][0] + w["spent_errors"], *w["b"][1:]) for w in rows
                                         if w["stage"] in ("qualification", "evaluation")}),
            rule=B.RULE_BY_SERIES[s], calibration_per_load_action=sorted(set(groups.values())),
            windows_with_recorded_forecast=sum(w["U"] is not None for w in rows),
            delay_assigned=sum(bool(w["prescribed_delay_s"]) for w in rows),
            delay_applied=sum(w["disturbed"] for w in rows),
            first_utc=rows[0]["utc_completed"], last_utc=rows[-1]["utc_completed"],
            window_seconds=sorted({rnd(w["planned_ops"] / w["rate"] + 0.2, 4) for w in rows}),
            forecast_age_s=forecast_age(rows),
            stored_equals_recomputed=sum(w[f"X{j}"] == w[f"R{j}"] for w in rows for j in "1234"),
            components=4 * len(rows))
    return out


# ------------------------------------------------------------------ 2. stated numbers

def cells(W):
    out = defaultdict(lambda: defaultdict(list))
    for w in W:
        if w["stage"] != "pilot":
            out[w["series"], w["cycle"], w["load"]][w["stage"]].append(w)
    return out


def columns(windows, action):
    rows = [w["X"] for w in sorted(windows, key=lambda w: w["key"]) if w["action"] == action]
    return [list(c) for c in zip(*rows)] if rows else None


def table_of(windows, rule):
    return {a: B.envelope(columns(windows, a), a, rule) for a in ("a0", "aE", "aS") if columns(windows, a)}


def exceeded(w, u):
    return [w["X"][j] > u[j] for j in range(4)]


def stated(W):
    C = cells(W)
    out = {}
    ev = [w for w in W if w["series"] == "r08" and w["stage"] == "evaluation"]
    by_action = defaultdict(Counter)
    for w in ev:
        c = by_action[w["action"]]
        over = exceeded(w, w["U"])
        c["windows"] += 1
        c["requests"] += w["planned_ops"]
        c["failed_requests"] += w["failed_ops"]
        c["forecast_exceeded"] += any(over)
        c["exceeded_readiness_only"] += over == [False, False, False, True]
        c["exceeded_with_delay"] += any(over) and w["disturbed"]
        c["norm_broken"] += violated(w)
    out["r08_evaluation"] = dict(
        windows=len(ev), exceeded=sum(c["forecast_exceeded"] for c in by_action.values()),
        by_action={a: dict(c) for a, c in sorted(by_action.items())},
        by_cycle={c: dict(windows=sum(w["cycle"] == c for w in ev),
                          delay_assigned=sum(bool(w["prescribed_delay_s"]) for w in ev if w["cycle"] == c),
                          delay_applied=sum(w["disturbed"] for w in ev if w["cycle"] == c),
                          exceeded=sum(any(exceeded(w, w["U"])) for w in ev if w["cycle"] == c))
                  for c in (1, 2)})
    # the two forecast versions of one series on the same windows
    same = {}
    for s in ("r05", "r06", "r07", "r08"):
        tables = {c: table_of(C[s, c, "reference"]["calibration"], "v2") for c in (1, 2)}
        grid = {}
        for tc in (1, 2):
            for wc in (1, 2):
                rows = C[s, wc, "reference"]["evaluation"]
                over = [any(exceeded(w, tables[tc][w["action"]])) for w in rows]
                grid[f"table{tc}_on_cycle{wc}"] = dict(
                    windows=len(rows), exceeded=sum(over),
                    delay_applied=sum(w["disturbed"] for w in rows),
                    exceeded_with_delay=sum(o and w["disturbed"] for o, w in zip(over, rows)),
                    exceeded_without_delay=sum(o and not w["disturbed"] for o, w in zip(over, rows)),
                    table_built_before_windows=tc <= wc)
        same[s] = grid
    out["two_versions_same_windows"] = same
    # recorded forecast must equal my reproduction of the runner rule in every later window
    checked = equal = 0
    for (s, c, load), stages in C.items():
        if not stages.get("calibration"):
            continue
        t = table_of(stages["calibration"], B.RULE_BY_SERIES[s])
        for w in stages.get("qualification", []) + stages.get("evaluation", []):
            checked += 1
            equal += all(math.isclose(a, b, rel_tol=1e-12, abs_tol=1e-12) for a, b in zip(t[w["action"]], w["U"]))
    out["rule_reproduction"] = dict(windows=checked, identical=equal)
    # known reverse transfer: CI tables on fixed-action local windows
    local = [w for s in ("r05", "r06", "r07") for c in (1, 2)
             for st in ("calibration", "qualification") for w in C[s, c, "reference"][st]]
    ci = [table_of(C["r08", c, "reference"]["calibration"], "v2") for c in (1, 2)]
    hits = [[any(exceeded(w, t[w["action"]])) for t in ci] for w in local]
    back = [w for c in (1, 2) for st in ("calibration", "qualification") for w in C["r08", c, "reference"][st]]
    src = [table_of(C[s, c, "reference"]["calibration"], "v2") for s in ("r05", "r06", "r07") for c in (1, 2)]
    out["environment_transfer_fixed_actions"] = dict(
        ci_tables_on_local=dict(windows=len(local), pairs=2 * len(local), pairs_exceeded=sum(map(sum, hits)),
                                windows_exceeding_any=sum(map(any, hits)), windows_exceeding_both=sum(map(all, hits))),
        local_tables_on_ci=dict(windows=len(back), pairs=len(src) * len(back),
                                pairs_exceeded=sum(any(exceeded(w, t[w["action"]])) for w in back for t in src)))
    # the width that carried the r08 qualification result
    src_t = table_of(C["r07", 2, "reference"]["calibration"], "v2")
    width = {}
    for c in (1, 2):
        q = C["r08", c, "reference"]["qualification"]
        width[f"cycle{c}"] = dict(
            windows=len(q), exceeded=sum(any(exceeded(w, src_t[w["action"]])) for w in q),
            p95_bound_over_largest={a: rnd(src_t[a][1] / max(w["X"][1] for w in q if w["action"] == a), 4)
                                    for a in ("a0", "aE", "aS")})
    out["r07_table_on_r08_qualification"] = width
    return out


# ------------------------------------------------------------------ 3. recorded forecast

def condition(w):
    return f"{w['env']}-{w['rate']}"


def recorded(W):
    rows = [w for w in W if w["U"] is not None]
    out = {}
    for name, keep in (("all_windows", lambda w: True), ("without_inserted_delay", lambda w: not w["disturbed"])):
        groups = defaultdict(list)
        for w in rows:
            if keep(w):
                for key in ((condition(w), w["action"]), (condition(w), "all"), ("all", w["action"]),
                            ("all", "all"), ("series " + w["series"], "all"), ("stage " + w["stage"], "all")):
                    groups[key].append((w, w["U"]))
        out[name] = {f"{k[0]}|{k[1]}": score(v) for k, v in sorted(groups.items())}
    return out


# ------------------------------------------------------------------ 4-5. splits and methods

def cap(u):
    """The sampled CPU metric cannot exceed 100 % by its definition in the lab."""
    return [u[0], u[1], min(100.0, u[2]) if math.isfinite(u[2]) else u[2], u[3]]


def methods(source, action, rule):
    cols = columns(source, action)
    if cols is None:
        return {}
    out = {"a_mean": cap(B.fixed_margin(cols, MARGIN, "mean")), "a_last": cap(B.fixed_margin(cols, MARGIN, "last")),
           "b_envelope": B.envelope(cols, action, rule)}
    for level in LEVELS:
        tag = f"{round(level*100)}"
        out["d_conformal" + tag] = B.conformal(cols, level)
        out["d_joint" + tag] = cap(B.conformal_joint(cols, level))
    for m in MARGINS:
        out[f"sens_mean_{m}"] = cap(B.fixed_margin(cols, m, "mean"))
        out[f"sens_last_{m}"] = cap(B.fixed_margin(cols, m, "last"))
    out["calibration_n"] = len(cols[0])
    return out


def plan_splits(C):
    """(family, name, source cells, target cell, target stages, source earlier than target)."""
    S = []
    later = ("qualification", "evaluation")
    everything = ("calibration", "qualification", "evaluation")
    for key in sorted(C, key=lambda k: (ORDER.index(k[0]), k[1], k[2])):
        if C[key].get("calibration") and any(C[key].get(s) for s in later):
            S.append(("S1 same cycle", "%s c%d %s" % key, [key], key, later, True))
    chains = {"local-160": [("r01", 0, "higher"), ("r02", 0, "reference"), ("r03", 0, "reference"),
                            ("r04", 1, "reference"), ("r04", 2, "reference")],
              "local-40": [("r05", 1, "reference"), ("r05", 2, "reference"), ("r06", 1, "reference"),
                           ("r06", 2, "reference"), ("r07", 1, "reference"), ("r07", 2, "reference")],
              "ci-40": [("r08", 1, "reference"), ("r08", 2, "reference")]}
    for name, chain in chains.items():
        for i in range(1, len(chain)):
            S.append(("S2 next cycle", f"{name}: {chain[i-1][0]} c{chain[i-1][1]} -> {chain[i][0]} c{chain[i][1]}",
                      [chain[i - 1]], chain[i], everything, True))
            if i >= 2:
                S.append(("S2x all earlier cycles", f"{name}: {i} cycles -> {chain[i][0]} c{chain[i][1]}",
                          chain[:i], chain[i], everything, True))
    for s, a, b in (("r01", "moderate", "higher"), ("r02", "reference", "shifted")):
        for x, y in ((a, b), (b, a)):
            up = C[s, 0, x]["calibration"][0]["rate"] < C[s, 0, y]["calibration"][0]["rate"]
            S.append(("S3 load up" if up else "S3 load down", f"{s}: {x} -> {y}", [(s, 0, x)], (s, 0, y),
                      ("evaluation",), True))
    for a, b in ((("r03", 0, "reference"), ("r05", 1, "reference")), (("r04", 2, "reference"), ("r05", 1, "reference"))):
        S.append(("S3 load down", f"{a[0]} c{a[1]} 160 -> {b[0]} c{b[1]} 40", [a], b, everything, True))
        S.append(("S3 load up (source later)", f"{b[0]} c{b[1]} 40 -> {a[0]} c{a[1]} 160", [b], a, everything, False))
    for c in (1, 2):
        S.append(("S4 local to CI", f"r07 c2 -> r08 c{c}", [("r07", 2, "reference")], ("r08", c, "reference"),
                  everything, True))
        S.append(("S4 CI to local (source later)", f"r08 c1 -> r07 c{c}", [("r08", 1, "reference")],
                  ("r07", c, "reference"), everything, False))
    return S


def run_splits(W, keep=None):
    """keep: optional dict that receives the pooled (window, bound) pairs by family and method."""
    C = cells(W)
    per_split, pooled, sens = [], defaultdict(lambda: defaultdict(list)), defaultdict(lambda: defaultdict(list))
    for family, name, sources, target, stages, earlier in plan_splits(C):
        source = [w for key in sources for w in C[key]["calibration"]]
        rule = B.RULE_BY_SERIES[sources[-1][0]]
        test = [w for st in stages for w in C[target].get(st, [])]
        if earlier and max(w["key"] for w in source) > min(w["key"] for w in test):
            raise ValueError("split is not ordered in time: " + name)
        tables = {a: methods(source, a, rule) for a in ("a0", "aE", "aS")}
        pairs = defaultdict(list)
        for w in test:
            t = tables[w["action"]]
            for m, u in t.items():
                if m == "calibration_n":
                    continue
                if m.startswith("sens_"):
                    sens[family][m].append((w, u))
                else:
                    pairs[m].append((w, u))
            if w["U"] is not None:
                pairs["c_recorded"].append((w, w["U"]))
        entry = dict(family=family, split=name, source_earlier_than_target=earlier, rule=rule,
                     calibration_per_action=sorted({t["calibration_n"] for t in tables.values() if t}),
                     test_windows=len(test), methods={m: slim(score(p)) for m, p in sorted(pairs.items())})
        per_split.append(entry)
        for m, p in pairs.items():
            pooled[family][m].extend(p)
    if keep is not None:
        keep.update({f: dict(ms) for f, ms in pooled.items()})
    return dict(
        splits=per_split,
        by_family={f: {m: score(p) for m, p in sorted(ms.items())} for f, ms in sorted(pooled.items())},
        margin_sensitivity={f: {m: slim(score(p)) | {"median_bound_over_p95": rnd(quantile(
            [u[1] / w["X"][1] for w, u in p if w["X"][1] > 0], .5))} for m, p in sorted(ms.items())}
            for f, ms in sorted(sens.items())})


# ------------------------------------------------------------------ 6. consequences

def consequences(W):
    ev = [w for w in W if w["stage"] == "evaluation"]
    by = defaultdict(Counter)
    for w in ev:
        c = by[w["series"], w["policy"]]
        over, bad = any(exceeded(w, w["U"])), violated(w)
        c["assigned_windows"] += 1
        c["changed"] += w["action"] != "a0"
        c["forecast_exceeded"] += over
        c["forecast_exceeded_with_delay"] += over and w["disturbed"]
        c["norm_broken"] += bad
        c["budget_spent_before_decision"] += w["b"][0] < 0
        c["exceeded_and_broken"] += over and bad
        c["exceeded_only"] += over and not bad
        c["broken_only"] += bad and not over
        c["requests"] += w["planned_ops"]
        c["failed_requests"] += w["failed_ops"]
        c["failed_before_decision"] += w["failed_prefix_ops"]
        c["failed_after_decision"] += int(w["X"][0])
        c["windows_with_failed_after_decision"] += w["X"][0] > 0
        c["failed_after_decision_in_norm_ok_windows"] += 0 if bad else int(w["X"][0])
    blocks = defaultdict(dict)
    for w in ev:
        blocks[w["series"], w["cycle"], w["block"]][w["policy"]] = w
    pairs = {}
    for a, b in (("full", "no_limits"), ("monitor", "frozen"), ("readmit", "no_readmit"),
                 ("full", "keep"), ("monitor", "keep"), ("readmit", "keep")):
        acc = defaultdict(Counter)
        for (s, _, _), g in blocks.items():
            if a in g and b in g:
                c = acc[s]
                c["blocks"] += 1
                c["action_differs"] += g[a]["action"] != g[b]["action"]
                c["first_failed_after_decision"] += int(g[a]["X"][0])
                c["second_failed_after_decision"] += int(g[b]["X"][0])
                c["first_norm_broken"] += violated(g[a])
                c["second_norm_broken"] += violated(g[b])
                c["only_first_broken"] += violated(g[a]) and not violated(g[b])
                c["only_second_broken"] += violated(g[b]) and not violated(g[a])
                c["first_changed"] += g[a]["action"] != "a0"
                c["second_changed"] += g[b]["action"] != "a0"
        if acc:
            pairs[f"{a}_vs_{b}"] = {s: dict(c) for s, c in sorted(acc.items())}
    return dict(by_series_policy={f"{s}|{p}": dict(c) for (s, p), c in sorted(by.items())}, paired_blocks=pairs)


# ------------------------------------------------------------------ 7. additions of the cross-check

def frac(k, n):
    return dict(k=k, n=n, share=rnd(k / n, 4) if n else None)


def covered(w, u):
    return not any(exceeded(w, u))


def envelope_on(C, source, target, stages):
    """Rule (b) of the source cell on the windows of the target cell."""
    t = table_of(C[source]["calibration"], B.RULE_BY_SERIES[source[0]])
    rows = [w for st in stages for w in C[target].get(st, [])]
    return frac(sum(covered(w, t[w["action"]]) for w in rows), len(rows))


def spread(groups):
    """bounds.group_spread with rounded output; a calculation model."""
    g = B.group_spread(groups)
    return {k: ([rnd(x, 4) for x in v] if isinstance(v, list) else rnd(v, 4)) for k, v in g.items()}


def flag_violation(w):
    """The violation flag as the lab writes it: X_j > b_j, also when the residual budget is negative.

    crosscheck/lab_records.py compares this with the flags stored in the records.
    """
    return any(w["X"][j] > w["b"][j] for j in range(4))


def event_totals(rows, broken):
    over = [any(exceeded(w, w["U"])) for w in rows]
    bad = [broken(w) for w in rows]
    return dict(windows=len(rows), forecast_exceeded=sum(over), limit_violated=sum(bad),
                both=sum(o and b for o, b in zip(over, bad)),
                exceeded_without_violation=sum(o and not b for o, b in zip(over, bad)),
                violated_without_exceedance=sum(b and not o for o, b in zip(over, bad)),
                failed_after_decision=sum(int(w["X"][0]) for w in rows))


def crosscheck(W, split, pooled):
    """Numbers asked for by the blind second pass.  Evidence kind: recomputation of old logs,
    except the entries named "calculation_model"."""
    C = cells(W)
    F = [w for w in W if w["U"] is not None]
    later, everything = ("qualification", "evaluation"), ("calibration", "qualification", "evaluation")
    out = {}

    # R1: two bound rules, not one
    rules = defaultdict(Counter)
    for (s, c, load), stages in C.items():
        if stages.get("calibration"):
            rule = B.RULE_BY_SERIES[s]
            t = table_of(stages["calibration"], rule)
            for w in [x for st in later for x in stages.get(st, [])]:
                rules[rule]["windows"] += 1
                rules[rule]["identical"] += all(math.isclose(a, b, rel_tol=1e-12, abs_tol=1e-12)
                                                for a, b in zip(t[w["action"]], w["U"]))
    out["bound_rules"] = {rule: dict(series=[s for s in ORDER if B.RULE_BY_SERIES[s] == rule],
                                     windows_with_forecast=rules[rule]["windows"],
                                     identical=rules[rule]["identical"]) for rule in ("v1", "v2")}

    # R2: what stands behind the 990 windows
    by_pair = defaultdict(list)
    for w in F:
        by_pair[w["series"], w["cycle"]].append(w)
    pairs = []
    for (s, c), rows in sorted(by_pair.items()):
        calm = [w for w in rows if not w["disturbed"]]
        pairs.append(dict(
            series=s, cycle=c, env=rows[0]["env"],
            calibration_windows=sum(len(v.get("calibration", [])) for k, v in C.items() if k[:2] == (s, c)),
            tables=len({(w["load"], w["action"]) for w in rows}),
            covered=frac(sum(covered(w, w["U"]) for w in rows), len(rows)),
            delay_windows=len(rows) - len(calm),
            covered_without_delay=frac(sum(covered(w, w["U"]) for w in calm), len(calm)),
            first_utc=min(w["utc_completed"] for w in rows), last_utc=max(w["utc_completed"] for w in rows),
            span_minutes=rnd((max(seconds(w["utc_completed"]) for w in rows)
                              - min(seconds(w["utc_completed"]) for w in rows)) / 60, 3)))
    by_series = defaultdict(lambda: [0, 0])
    for q in pairs:
        by_series[q["series"]][0] += q["covered"]["k"]
        by_series[q["series"]][1] += q["covered"]["n"]
    stamps = sorted(seconds(w["utc_completed"]) for w in W)
    out["coverage_structure"] = dict(
        by_series_cycle=pairs,
        series=len(by_series), series_cycle_pairs=len(pairs),
        calibration_cells=len({(w["series"], w["cycle"], w["load"]) for w in F}),
        tables=len({(w["series"], w["cycle"], w["load"], w["action"]) for w in F}),
        nodes=len({w["env"] for w in F}),
        first_utc=min(w["utc_completed"] for w in W), last_utc=max(w["utc_completed"] for w in W),
        span_hours=rnd((stamps[-1] - stamps[0]) / 3600, 4),
        pair_share_min=min(pairs, key=lambda q: q["covered"]["k"] / q["covered"]["n"])["covered"],
        pair_share_max=max(pairs, key=lambda q: q["covered"]["k"] / q["covered"]["n"])["covered"],
        pairs_fully_covered=sum(q["covered"]["k"] == q["covered"]["n"] for q in pairs),
        pair_span_minutes=[min(q["span_minutes"] for q in pairs), max(q["span_minutes"] for q in pairs)],
        calculation_model=dict(
            by_series_cycle=spread([(q["covered"]["k"], q["covered"]["n"]) for q in pairs]),
            by_series=spread([tuple(v) for _, v in sorted(by_series.items())]),
            by_series_cycle_without_delay=spread([(q["covered_without_delay"]["k"], q["covered_without_delay"]["n"])
                                                  for q in pairs])))

    # R2: how "58 of 58" is composed
    best = []
    for cond in sorted({condition(w) for w in F}):
        for a in ("aE", "aS"):
            rows = [w for w in F if condition(w) == cond and w["action"] == a]
            calm = [w for w in rows if not w["disturbed"]]
            if calm and all(covered(w, w["U"]) for w in calm):
                parts = []
                for key in sorted({(w["series"], w["cycle"]) for w in rows}):
                    part = [w for w in rows if (w["series"], w["cycle"]) == key]
                    parts.append(dict(series=key[0], cycle=key[1], windows=len(part),
                                      delay_windows_dropped=sum(w["disturbed"] for w in part),
                                      delay_windows_exceeded=sum(w["disturbed"] and not covered(w, w["U"]) for w in part),
                                      kept=sum(not w["disturbed"] for w in part)))
                best.append(dict(condition=cond, action=a, windows=len(rows), kept=len(calm),
                                 covered_all_windows=sum(covered(w, w["U"]) for w in rows),
                                 lower95_kept=rnd(B.cp_lower(len(calm), len(calm)), 4), parts=parts))
    out["full_coverage_cases_for_change_actions"] = best

    # R5: transfer written pair by pair
    ref = "reference"
    S = split["splits"]

    def part(family):
        rows = []
        for e in S:
            if e["family"] == family:
                names = [x for x in e["split"].replace(":", " ").split() if x[:1] == "r" and x[1:3].isdigit()]
                v = e["methods"]["b_envelope"]["covered_all_four"]
                rows.append(dict(split=e["split"], same_series=len(set(names)) == 1, k=v["k"], n=v["n"]))
        return rows

    def total(rows, same=None):
        rows = [r for r in rows if same is None or r["same_series"] == same]
        return frac(sum(r["k"] for r in rows), sum(r["n"] for r in rows))

    down, up, nxt = part("S3 load down"), part("S3 load up"), part("S2 next cycle")
    out["transfer_by_pair"] = dict(
        r03_on_r04={f"cycle{c}": envelope_on(C, ("r03", 0, ref), ("r04", c, ref), everything) for c in (1, 2)},
        r03_on_r05={f"cycle{c}": envelope_on(C, ("r03", 0, ref), ("r05", c, ref), everything) for c in (1, 2)},
        r04c2_on_r05={f"cycle{c}": envelope_on(C, ("r04", 2, ref), ("r05", c, ref), everything) for c in (1, 2)},
        r05c2_on_r06c1=envelope_on(C, ("r05", 2, ref), ("r06", 1, ref), everything),
        load_down=dict(by_split=down, all=total(down), inside_one_series=total(down, True),
                       between_series=total(down, False)),
        load_up=dict(by_split=up, all=total(up), inside_one_series=total(up, True)),
        next_cycle=dict(by_split=nxt, all=total(nxt), inside_one_series=total(nxt, True),
                        between_series=total(nxt, False),
                        splits_without_exceedance=sum(r["k"] == r["n"] for r in nxt)),
        ci_to_local=dict(
            first_cycle_table_on_both_cycles={f"cycle{c}": envelope_on(C, ("r08", 1, ref), ("r07", c, ref), everything)
                                              for c in (1, 2)},
            same_cycle_tables={f"cycle{c}": envelope_on(C, ("r08", c, ref), ("r07", c, ref), everything)
                               for c in (1, 2)}),
        conditions={s: dict(loads_ops_per_s=sorted({w["rate"] for w in W if w["series"] == s}),
                            window_seconds=sorted({rnd(w["planned_ops"] / w["rate"] + 0.2, 4) for w in W
                                                   if w["series"] == s}),
                            rule=B.RULE_BY_SERIES[s]) for s in ORDER})
    for key in ("first_cycle_table_on_both_cycles", "same_cycle_tables"):
        v = out["transfer_by_pair"]["ci_to_local"][key]
        v["both"] = frac(sum(x["k"] for x in v.values()), sum(x["n"] for x in v.values()))

    # node state between series: the keep-configuration windows of calibration
    state = []
    for (s, c) in sorted({(w["series"], w["cycle"]) for w in W if w["stage"] == "calibration"}):
        cal = [w for w in W if (w["series"], w["cycle"], w["stage"]) == (s, c, "calibration")]
        rates = sorted({w["rate"] for w in cal})
        for rate in rates + (["all"] if len(rates) > 1 else []):
            part = [w for w in cal if rate == "all" or w["rate"] == rate]
            keep = [w for w in part if w["action"] == "a0"]
            state.append(dict(series=s, cycle=c, rate=rate, keep_windows=len(keep),
                              p95_ms_median=rnd(quantile([w["X"][1] for w in keep], .5), 4),
                              p95_ms_min_max=[rnd(min(w["X"][1] for w in keep), 4), rnd(max(w["X"][1] for w in keep), 4)],
                              cpu_pct_median=rnd(quantile([w["X"][2] for w in keep], .5), 4),
                              new_errors_max_any_action=max(int(w["X"][0]) for w in part)))
    out["node_state_in_calibration"] = state

    # R6: the joint conformal score by split, by scale and on the inserted-delay windows
    by_split = []
    for e in S:
        v = e["methods"]["d_joint90"]["covered_all_four_finite_bound"]
        if e["family"] == "S1 same cycle" and v["n"]:
            by_split.append(dict(split=e["split"], k=v["k"], n=v["n"], share=rnd(v["k"] / v["n"], 4)))
    scales = {}
    for name, scale in B.JOINT_SCALES.items():
        acc = defaultdict(Counter)
        for family, _, sources, target, stages, _ in plan_splits(C):
            if family not in ("S1 same cycle", "S2 next cycle"):
                continue
            source = [w for key in sources for w in C[key]["calibration"]]
            bound = {a: cap(B.conformal_joint(columns(source, a), .90, scale)) for a in ("a0", "aE", "aS")
                     if columns(source, a)}
            for w in [x for st in stages for x in C[target].get(st, [])]:
                u = bound[w["action"]]
                if all(math.isfinite(v) for v in u):
                    acc[family]["n"] += 1
                    acc[family]["k"] += covered(w, u)
        scales[name] = dict(scale=list(scale), same_cycle=frac(acc["S1 same cycle"]["k"], acc["S1 same cycle"]["n"]),
                            next_cycle=frac(acc["S2 next cycle"]["k"], acc["S2 next cycle"]["n"]))
    delay = {}
    for m in ("d_joint90", "d_conformal90", "b_envelope"):
        fin = [(w, u) for w, u in pooled["S1 same cycle"][m] if all(math.isfinite(v) for v in u)]
        hit = [(w, u) for w, u in fin if w["disturbed"]]
        calm = [(w, u) for w, u in fin if not w["disturbed"]]
        delay[m] = dict(delay_windows=frac(sum(covered(w, u) for w, u in hit), len(hit)),
                        other_windows=frac(sum(covered(w, u) for w, u in calm), len(calm)))
    single = {}
    for family, tag in (("S1 same cycle", "same_cycle"), ("S2 next cycle", "next_cycle")):
        fin = [(w, u) for w, u in pooled[family]["d_conformal90"] if all(math.isfinite(v) for v in u)]
        single[tag] = dict(windows_with_finite_bound=len(fin),
                           covered={m: sum(w["X"][j] <= u[j] for w, u in fin) for j, m in enumerate(B.METRICS)},
                           covered_all_four=frac(sum(covered(w, u) for w, u in fin), len(fin)))
    out["conformal_090_per_indicator"] = single
    # exchangeability: the inserted delay exists only in evaluation windows, never in calibration
    out["inserted_delay_by_stage"] = {
        st: dict(windows=sum(w["stage"] == st for w in W),
                 assigned=sum(w["stage"] == st and bool(w["prescribed_delay_s"]) for w in W),
                 applied=sum(w["stage"] == st and w["disturbed"] for w in W),
                 action_chosen_by_policy=st == "evaluation")
        for st in ("pilot", "calibration", "qualification", "evaluation")}
    out["joint_conformal_090"] = dict(
        same_cycle_by_split=by_split, splits=len(by_split),
        splits_below_level=sum(10 * r["k"] < 9 * r["n"] for r in by_split),
        split_share_min=min(by_split, key=lambda r: r["k"] / r["n"]),
        split_share_max=max(by_split, key=lambda r: r["k"] / r["n"]),
        pooled=share(sum(r["k"] for r in by_split), sum(r["n"] for r in by_split)),
        scale_sensitivity=scales,
        same_cycle_range=[min(v["same_cycle"]["k"] for v in scales.values()),
                          max(v["same_cycle"]["k"] for v in scales.values())],
        next_cycle_range=[min(v["next_cycle"]["k"] for v in scales.values()),
                          max(v["next_cycle"]["k"] for v in scales.values())],
        inserted_delay=delay)

    # R7: forbidden harmless changes with and without the series that has no finite conformal bound
    adm = {}
    for m in ("b_envelope", "a_mean", "d_conformal90", "d_joint90"):
        adm[m] = {}
        for name, keep in (("r01", lambda w: w["series"] == "r01"), ("other_series", lambda w: w["series"] != "r01"),
                           ("all", lambda w: True)):
            c = Counter()
            for w, u in pooled["S1 same cycle"][m]:
                if w["action"] != "a0" and keep(w):
                    ok, bad = admitted(u, w), violated(w)
                    c["change_windows"] += 1
                    c["no_finite_bound"] += any(math.isinf(v) for v in u)
                    c["harmless"] += not bad
                    c["forbidden_harmless"] += (not ok) and not bad
                    c["violated"] += bad
                    c["missed_violations"] += ok and bad
            adm[m][name] = {k: c[k] for k in ("change_windows", "no_finite_bound", "harmless", "forbidden_harmless",
                                             "violated", "missed_violations")}
    out["admission_by_subset"] = adm

    # R8: the three events over all evaluation windows and over r07 + r08, two definitions of a violation
    ev = [w for w in W if w["stage"] == "evaluation"]
    late = [w for w in ev if w["series"] in ("r07", "r08")]
    differ = [w for w in ev if violated(w) != flag_violation(w)]
    only = Counter(f"{w['series']}|{w['policy']}" for w in ev if violated(w) and not any(exceeded(w, w["U"])))
    out["events_in_evaluation"] = dict(
        all_series=dict(series=sorted({w["series"] for w in ev}),
                        residual_budget_definition=event_totals(ev, violated),
                        recorded_flag_definition=event_totals(ev, flag_violation)),
        r07_r08=dict(residual_budget_definition=event_totals(late, violated),
                     recorded_flag_definition=event_totals(late, flag_violation)),
        definitions_differ=dict(windows=len(differ), by_series=dict(Counter(w["series"] for w in differ)),
                                budget_spent_before_decision=sum(w["b"][0] < 0 for w in differ),
                                new_errors_in_them=sum(int(w["X"][0]) for w in differ)),
        violated_without_exceedance_by_series_policy=dict(sorted(only.items())))

    # new finding (a): the price of every configuration change for the regular user
    price = []
    for s in ORDER:
        for st in ("pilot", "calibration", "qualification", "evaluation"):
            rows = [w for w in W if w["series"] == s and w["stage"] == st and w["action"] != "a0"]
            if rows:
                price.append(dict(series=s, stage=st, change_windows=len(rows),
                                  with_refusal=sum(w["X"][0] > 0 for w in rows),
                                  refusals=sum(int(w["X"][0]) for w in rows)))

    def sums(rows):
        return dict(change_windows=sum(r["change_windows"] for r in rows),
                    with_refusal=sum(r["with_refusal"] for r in rows), refusals=sum(r["refusals"] for r in rows))

    per_action = {}
    for a in ("aE", "aS", "a0"):
        rows = [w for w in late if w["action"] == a]
        per_action[a] = dict(windows=len(rows), refusals=sum(int(w["X"][0]) for w in rows),
                             windows_by_refusals={str(k): v for k, v in sorted(Counter(int(w["X"][0]) for w in rows).items())})
    whole = {s: sums([r for r in price if r["series"] == s]) for s in ORDER}
    always = [s for s in ORDER if whole[s]["with_refusal"] == whole[s]["change_windows"]]
    middle = [s for s in always if s not in ("r07", "r08")]
    out["refusals_per_change"] = dict(
        series_with_refusal_in_every_change_window=dict(series=always, **sums([r for r in price if r["series"] in always])),
        same_without_r07_r08=dict(series=middle, **sums([r for r in price if r["series"] in middle])),
        by_series_stage=price,
        r07_r08_evaluation=sums([r for r in price if r["series"] in ("r07", "r08") and r["stage"] == "evaluation"]),
        r07_r08_all_stages=sums([r for r in price if r["series"] in ("r07", "r08")]),
        all_series_all_stages=sums(price),
        by_series_all_stages=whole,
        without_refusal_by_series_rate_action=dict(sorted(Counter(
            f"{w['series']}|{w['rate']}|{w['action']}" for w in W if w["action"] != "a0" and w["X"][0] == 0).items())),
        r07_r08_evaluation_by_action=per_action)

    # CLAIMS row 21: the table is older than the window in which it is used
    last_cal = {}
    for w in W:
        if w["stage"] == "calibration":
            key = (w["series"], w["cycle"])
            last_cal[key] = max(last_cal.get(key, 0.0), seconds(w["utc_completed"]))
    gaps = [seconds(w["utc_completed"]) - last_cal[w["series"], w["cycle"]] - (w["planned_ops"] / w["rate"] + 0.2)
            for w in F]
    out["table_before_window"] = dict(
        windows=len(F), last_calibration_completed_before_window_start=sum(g > 0 for g in gaps),
        smallest_gap_s=rnd(min(gaps), 4),
        note="window start is taken as the completion stamp minus the nominal window length")
    return out


# ------------------------------------------------------------------ report

def report():
    W = load()
    pooled = {}
    split = run_splits(W, pooled)
    return dict(
        evidence_kind="recomputation of old logs; no new measurement",
        inventory=inventory(W), stated=stated(W), recorded_forecast=recorded(W),
        split_comparison=split, consequences=consequences(W),
        crosscheck=crosscheck(W, split, pooled),
        third_pilot=pilot3.summary(pilot3.episodes()),
        required_sizes=dict(
            windows_without_exceedance={str(l): B.min_windows(l) for l in LEVELS},
            calibration_for_finite_conformal_bound={str(l): B.min_calibration(l) for l in LEVELS},
            calibration_for_joint_bonferroni={str(l): B.min_calibration(1 - (1 - l) / 4) for l in LEVELS}))


def main(argv):
    import render
    data = json.loads(json.dumps(report(), sort_keys=True))
    text = json.dumps(data, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    tables = render.tables(data)
    if argv == ["--write"]:
        RESULT.write_text(text, encoding="utf-8", newline="\n")
        TABLES.write_text(tables, encoding="utf-8", newline="\n")
        print("written", RESULT.name, TABLES.name)
        return 0
    ok = RESULT.read_text(encoding="utf-8") == text and TABLES.read_text(encoding="utf-8") == tables
    print("result.json and TABLES.md reproduced:" if ok else "DIFFERENT from stored files:", ok)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
