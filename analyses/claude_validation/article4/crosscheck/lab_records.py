"""Article 4, cross-check: facts that need the raw archives and texts of the lab.

Evidence kind of the counts: recomputation of old logs (raw gzip records and
stage manifests inside the eight zip archives, plan.json of the series).
Evidence kind of the text items: reading of code (runner.py) and reading of
documents (protocols, manuscript v0.15): the program only checks that the
quoted words stand at the stated line and counts lines.  No new measurement.

data/windows.csv does not carry these fields, so they are read here:

  node_identity         boot identifier and process start of the stage manifests;
                        origin of the monotonic clock of every window record;
  violation_flags       limit-violation and exceedance flags stored in the records;
  decision_reasons      why the policy kept the configuration (r03, r05);
  requests_r07_r08      requests before and after the decision in the change windows;
  r02_reference_table   the manuscript's statement "27 of 72 ... new - six";
  table_before_window   calibration finished before the window that uses the table;
  runner_status         the status string of the bound in the seven runner.py;
  quotes                the quoted disclaimers stand at the stated lines;
  level_words           lines with words about coverage, confidence, probability.

    python -B crosscheck/lab_records.py                 # compare with lab_records.json
    python -B crosscheck/lab_records.py --write         # rebuild it
    python -B crosscheck/lab_records.py --lab <path to article4-service-constraints-lab-v04>

The lab is taken from --lab, else from the environment variable ARTICLE4_LAB
(the laboratory folder), else from ARTICLE4_BRANCH_ROOT (a checkout of the branch
article4-external-analysis-v0.2, commit 4a16641), else from the sibling work tree
../wt-article4-ext of this repository, else from this repository (common/paths.py).
Nothing is written into the lab tree; archives are read in memory.
"""
import argparse
import datetime
import gzip
import hashlib
import json
import re
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARTICLE = HERE.parent
sys.path.insert(0, str(ARTICLE))
sys.path.insert(0, str(ARTICLE.parent))
import extract                                  # noqa: E402  (archive names and the window pattern)
from common import paths                        # noqa: E402

STORED = HERE / "lab_records.json"
LAB_RELATIVE = paths.ARTICLE4_LAB
TICKS_PER_SECOND = 100                          # assumption of the start_ticks estimate; see node_identity()
RUNNERS = ("runner.py", "r02/runner.py", "r03/runner.py", "r04/runner.py", "r05/runner.py", "r06/runner.py",
           "r07/runner.py")
MANUSCRIPT = "paper/article4_v0.15.md"
# (file, line, words that must stand in that line)
QUOTES = (
    ("PROTOCOL_RU.md", 134,
     "Шесть наблюдений на пару «интенсивность, действие» не обосновывают произвольную вероятность покрытия."),
    ("r02/PROTOCOL_RU.md", 77, "Они не устанавливают вероятностную гарантию покрытия."),
    ("r03/plan.json", 123, "all six complete in-context observations have every Xj defined and Xj <= Uj"),
    ("r04/plan.json", 123, "all six complete in-context observations have every Xj defined and Xj <= Uj"),
    ("r05/plan.json", 127, "all six complete in-domain observations have every Xj defined and Xj <= Uj"),
    ("r06/plan.json", 127, "all six complete in-domain observations have every Xj defined and Xj <= Uj"),
    ("r07/plan.json", 127, "all six complete in-domain observations have every Xj defined and Xj <= Uj"),
    ("r03/plan.json", 125, "historical qualification, not a guarantee of current or future coverage"),
    ("r04/plan.json", 125, "historical qualification, not a guarantee of current or future coverage"),
    ("r05/plan.json", 128, "historical qualification, not a guarantee of current or future coverage"),
    ("r06/plan.json", 128, "historical qualification, not a guarantee of current or future coverage"),
    ("r07/plan.json", 128, "historical qualification, not a guarantee of current or future coverage"),
    ("r08/PROTOCOL_RU.md", 46, "**Строгий положительный исход A:** все 18 назначенных окон исполнены"),
    ("r08/PROTOCOL_RU.md", 48,
     "Хотя бы одно определённое превышение в сопоставимом окне опровергает требование полного покрытия данного набора."),
    ("r08/PROTOCOL_RU.md", 48, "Ноль превышений на конечном наборе не задаёт вероятность или гарантию будущего покрытия."),
    ("PROTOCOL_RU.md", 176, "Не следует трактовать 72 строки как 72 независимых подтверждения общей гарантии безопасности."),
    ("r05/PROTOCOL_RU.md", 60, "Надбавки и нижние уровни не обеспечивают вероятностного покрытия."),
    (MANUSCRIPT, 460, "Шаги связаны переносом маски и не являются независимыми одинаково распределёнными наблюдениями."),
    (MANUSCRIPT, 460, "Функциональный опыт не устанавливает вероятностного покрытия"),
    (MANUSCRIPT, 588, "Итоговые частоты являются точными характеристиками объявленного конечного перебора."),
    (MANUSCRIPT, 588,
     "Применение биномиальных доверительных интервалов к этим строкам как к независимым случайным наблюдениям "
     "не соответствовало бы устройству опыта."),
    (MANUSCRIPT, 736, "Старая таблица превышена хотя бы по одной компоненте в 27 из 72 окон, новая — в шести."),
    (MANUSCRIPT, 1066, "новая калибровка уменьшила число превышений с 27 до шести из 72, но не устранила их"),
    (MANUSCRIPT, 1095, "Конечное покрытие наблюдений не даёт вероятностной гарантии прогнозов."),
)
LEVEL_WORDS = re.compile(r"coverage|confidence|quantile|probab|guarantee|покрыти|доверит|достоверн|квантил|вероятност|гарант",
                         re.IGNORECASE)
LEVEL_NUMBER = re.compile(r"(?<![\d.,])0[.,]\d+|\d+(?:[.,]\d+)?\s*%")
WORD_FILES = {
    "plan.json": ("plan.json", "r02/plan.json", "r03/plan.json", "r04/plan.json", "r05/plan.json", "r06/plan.json",
                  "r07/plan.json"),
    "runner.py": RUNNERS,
    "PROTOCOL_RU.md": ("PROTOCOL_RU.md", "r02/PROTOCOL_RU.md", "r03/PROTOCOL_RU.md", "r04/PROTOCOL_RU.md",
                       "r05/PROTOCOL_RU.md", "r06/PROTOCOL_RU.md", "r07/PROTOCOL_RU.md", "r08/PROTOCOL_RU.md"),
    "manuscript v0.15": (MANUSCRIPT,),
}


def find_lab(explicit=None):
    """--lab, then ARTICLE4_LAB, ARTICLE4_BRANCH_ROOT, the sibling work tree, this repository (common/paths.py)."""
    return paths.article4_lab(explicit)


def stamp(text):
    return datetime.datetime.fromisoformat(text)


def iso(moment):
    return moment.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_lab(lab):
    """All window records (without the request rows) and all stage manifests of the eight archives."""
    windows, manifests, sums = [], [], {}
    for series, (archive, prefix, plan_file, env) in extract.ARCHIVES.items():
        plan = json.loads((lab / plan_file).read_text(encoding="utf-8"))
        prefix_n = plan["prefix_operations"]
        sums[series] = extract.sha256(lab / archive)
        with zipfile.ZipFile(lab / archive) as z:
            for name in sorted(z.namelist()):
                if name.startswith(prefix) and name.endswith("run_manifest.json"):
                    m = json.loads(z.read(name))
                    manifests.append(dict(series=series, name=name[len(prefix):], platform=m.get("platform"),
                                          identity=m.get("process_identity_start"),
                                          lifecycle=m.get("process_lifecycle")))
                found = extract.PATTERN.search(name) if name.startswith(prefix) else None
                if not found:
                    continue
                cycle, stage, index = found.groups()
                r = json.loads(gzip.decompress(z.read(name)))
                ops = r["operations"]
                spec = r["spec"]
                windows.append(dict(
                    series=series, env=env, cycle=int(cycle or 0), stage=stage, index=int(index), id=r["id"],
                    policy=spec.get("policy"), family=spec.get("family"), load=spec["load"],
                    rate=plan["loads"][spec["load"]], prefix_target=spec.get("prefix_failure_target"),
                    action=r["action"], reason=(r.get("decision") or {}).get("reason"),
                    X=r["X"], U=r.get("forecast"), b=r["limits"], reference=r.get("reference_forecast"),
                    violation_flags=r.get("quality_violation_components"),
                    exceedance_flags=r.get("forecast_exceedance_components"),
                    start_ns=r["start_ns"], window_end_ns=r["window_end_ns"], utc_completed=r["utc_completed"],
                    requests=len(ops), requests_before=sum(o["index"] < prefix_n for o in ops),
                    failed_before=sum(o["index"] < prefix_n and not o["success"] for o in ops),
                    failed_after=sum(o["index"] >= prefix_n and not o["success"] for o in ops)))
    return windows, manifests, sums


# ------------------------------------------------------------------ node identity

def clock_origin(w):
    """UTC moment at which the monotonic clock of the window record was zero.

    The completion stamp is written a little after the end of the window, so the
    value is late by that delay (milliseconds).
    """
    return stamp(w["utc_completed"]) - datetime.timedelta(microseconds=w["window_end_ns"] / 1000)


def origin_groups(origins, tolerance_s=60.0):
    """Series whose clock origins lie within the tolerance form one group.  origins: {series: [datetime]}."""
    groups = []
    for series in sorted(origins, key=lambda s: min(origins[s])):
        lo, hi = min(origins[series]), max(origins[series])
        if groups and (lo - groups[-1]["hi"]).total_seconds() <= tolerance_s:
            groups[-1]["series"].append(series)
            groups[-1]["hi"] = max(groups[-1]["hi"], hi)
            groups[-1]["windows"] += len(origins[series])
        else:
            groups.append(dict(series=[series], lo=lo, hi=hi, windows=len(origins[series])))
    return [dict(series=sorted(g["series"]), windows=g["windows"], origin_first=iso(g["lo"]), origin_last=iso(g["hi"]),
                 spread_s=round((g["hi"] - g["lo"]).total_seconds(), 3)) for g in groups]


def node_identity(windows, manifests):
    origins, measured = defaultdict(list), {}
    for w in windows:
        origins[w["series"]].append(clock_origin(w))
    for s in origins:
        rows = [w for w in windows if w["series"] == s]
        measured[s] = [iso(min(stamp(w["utc_completed"]) for w in rows)), iso(max(stamp(w["utc_completed"]) for w in rows))]
    by_series = {}
    for s in sorted(origins):
        ms = [m for m in manifests if m["series"] == s]
        known = [m for m in ms if m["identity"]]
        boots = sorted({m["identity"]["boot_id"] for m in known})
        ticks = [stamp(m["lifecycle"]["ready_utc"]) - datetime.timedelta(seconds=m["identity"]["start_ticks"] / TICKS_PER_SECOND)
                 for m in known]
        by_series[s] = dict(
            platform=sorted({m["platform"] for m in ms}), stage_manifests=len(ms), manifests_with_boot_id=len(known),
            boot_ids=boots, process_ids=sorted({m["identity"]["pid"] for m in known}),
            boot_by_start_ticks=[iso(min(ticks)), iso(max(ticks))] if ticks else None,
            windows=len(origins[s]), clock_origin=[iso(min(origins[s])), iso(max(origins[s]))],
            measured_utc=measured[s])
    return dict(by_series=by_series, groups_by_clock_origin=origin_groups(origins),
                assumption="start_ticks are counted at %d per second; the monotonic clock is zero at the start of "
                           "the node instance" % TICKS_PER_SECOND)


# ------------------------------------------------------------------ flags, reasons, requests

def over(x, u):
    return [a > b for a, b in zip(x, u)]


def violation_flags(windows):
    ev = [w for w in windows if w["stage"] == "evaluation"]
    with_forecast = [w for w in windows if w["U"] is not None]
    flagged = [w for w in ev if any(w["violation_flags"])]
    exceeded = [w for w in ev if any(w["exceedance_flags"])]
    first_pass = [w for w in ev if w["X"][0] > max(w["b"][0], 0) or any(w["X"][j] > w["b"][j] for j in (1, 2, 3))]
    ids = lambda rows: {(w["series"], w["cycle"], w["id"]) for w in rows}
    differ = [w for w in ev if (w in flagged) != (w in first_pass)]
    return dict(
        stored_violation_flags_equal_X_over_b=sum(w["violation_flags"] == over(w["X"], w["b"]) for w in windows),
        windows=len(windows),
        stored_exceedance_flags_equal_X_over_U=sum(w["exceedance_flags"] == over(w["X"], w["U"]) for w in with_forecast),
        windows_with_forecast=len(with_forecast),
        evaluation=dict(
            windows=len(ev), forecast_exceeded=len(exceeded),
            by_stored_flags=dict(limit_violated=len(flagged), both=len(ids(flagged) & ids(exceeded)),
                                 exceeded_without_violation=len(ids(exceeded) - ids(flagged)),
                                 violated_without_exceedance=len(ids(flagged) - ids(exceeded))),
            by_residual_budget=dict(limit_violated=len(first_pass), both=len(ids(first_pass) & ids(exceeded)),
                                    exceeded_without_violation=len(ids(exceeded) - ids(first_pass)),
                                    violated_without_exceedance=len(ids(first_pass) - ids(exceeded))),
            definitions_differ=dict(windows=len(differ), by_series=dict(Counter(w["series"] for w in differ)),
                                    residual_budget_negative=sum(w["b"][0] < 0 for w in differ),
                                    new_errors=sum(w["X"][0] for w in differ),
                                    prefix_targets=dict(Counter(str(w["prefix_target"]) for w in differ)))))


def decision_reasons(windows):
    out = {}
    for s in ("r03", "r05"):
        rows = [w for w in windows if w["series"] == s and w["stage"] == "evaluation"]
        out[s] = {p: dict(windows=sum(w["policy"] == p for w in rows),
                          kept=sum(w["policy"] == p and w["action"] == "a0" for w in rows),
                          reasons=dict(sorted(Counter(str(w["reason"]) for w in rows if w["policy"] == p).items())))
                  for p in sorted({w["policy"] for w in rows})}
    return out


def requests_r07_r08(windows):
    out = {}
    for name, keep in (("change_windows", lambda w: w["action"] != "a0"), ("keep_windows", lambda w: w["action"] == "a0"),
                       ("all_windows", lambda w: True)):
        rows = [w for w in windows if w["series"] in ("r07", "r08") and w["stage"] == "evaluation" and keep(w)]
        out[name] = dict(windows=len(rows), requests=sum(w["requests"] for w in rows),
                         requests_before_decision=sum(w["requests_before"] for w in rows),
                         requests_after_decision=sum(w["requests"] - w["requests_before"] for w in rows),
                         failed_before_decision=sum(w["failed_before"] for w in rows),
                         failed_after_decision=sum(w["failed_after"] for w in rows),
                         windows_with_failed_after_decision=sum(w["failed_after"] > 0 for w in rows))
    return out


def r02_reference_table(windows, plan):
    """Manuscript v0.15, lines 736 and 1066: old (r01) table exceeded in 27 of 72 windows, the new one in six."""
    subset = {(p, f): a for p, f, a in plan["reference_diagnostic_subset"]}
    ev = [w for w in windows if w["series"] == "r02" and w["stage"] == "evaluation"]
    rows = [w for w in ev if (w["policy"], w["family"]) in subset]
    wrong_action = sum(w["action"] != subset[w["policy"], w["family"]] for w in rows)

    def count(part):
        return dict(windows=len(part), old_table_exceeded=sum(any(over(w["X"], w["reference"])) for w in part),
                    new_table_exceeded=sum(any(over(w["X"], w["U"])) for w in part))

    by_rate = {str(r): count([w for w in rows if w["rate"] == r]) for r in sorted({w["rate"] for w in rows})}
    by_component = dict(old=[sum(over(w["X"], w["reference"])[j] for w in rows) for j in range(4)],
                        new=[sum(over(w["X"], w["U"])[j] for w in rows) for j in range(4)])
    return dict(source_of_old_table=plan["reference_forecast_context"], subset=sorted(map(list, plan["reference_diagnostic_subset"])),
                windows_with_other_action=wrong_action, all=count(rows), by_rate=by_rate, exceeded_by_component=by_component,
                without_prescribed_prefix_errors=count([w for w in rows if w["prefix_target"] == 0]),
                all_evaluation_windows=count(ev),
                old_table_is_one_vector_per_action=len({(w["action"], tuple(w["reference"])) for w in ev})
                == len({w["action"] for w in ev}))


def table_before_window(windows):
    last = {}
    for w in windows:
        if w["stage"] == "calibration":
            key = (w["series"], w["cycle"])
            last[key] = max(last.get(key, 0), w["window_end_ns"])
    use = [w for w in windows if w["U"] is not None]
    gaps = [(w["start_ns"] - last[w["series"], w["cycle"]]) / 1e9 for w in use]
    return dict(windows=len(use), calibration_ended_before_window_start=sum(g > 0 for g in gaps),
                smallest_gap_s=round(min(gaps), 3), largest_gap_s=round(max(gaps), 3))


# ------------------------------------------------------------------ texts

def runner_status(lab):
    found = {}
    for name in RUNNERS:
        text = (lab / name).read_text(encoding="utf-8")
        found[name] = sorted(set(re.findall(r'"status"\s*:\s*"([^"]*guarantee[^"]*)"', text)))
    exact = "empirical envelope; no probability guarantee"
    return dict(files=len(found), strings=found,
                files_with_exact_string=sum(v == [exact] for v in found.values()), exact_string=exact,
                files_with_words_no_probability_guarantee=sum(any("no probability guarantee" in x for x in v)
                                                              for v in found.values()),
                files_with_words_empirical_envelope=sum(any("empirical envelope" in x for x in v)
                                                        for v in found.values()))


def check_quotes(lab, quotes=QUOTES):
    rows = []
    for name, line, words in quotes:
        lines = (lab / name).read_text(encoding="utf-8").splitlines()
        # the nearest heading above the line: shows what the quoted sentence is about
        heading = next((x.lstrip("# ").strip() for x in reversed(lines[:line]) if x.startswith("#")), None) \
            if name.endswith(".md") else None
        rows.append(dict(file=name, line=line, words=words, section=heading,
                         found=line <= len(lines) and words in lines[line - 1]))
    return dict(quotes=len(rows), found_at_stated_line=sum(r["found"] for r in rows), items=rows)


def level_words(lab):
    out = {}
    for group, names in WORD_FILES.items():
        hits = []
        for name in names:
            for no, line in enumerate((lab / name).read_text(encoding="utf-8").splitlines(), 1):
                if LEVEL_WORDS.search(line):
                    hits.append((name, no, bool(LEVEL_NUMBER.search(line))))
        out[group] = dict(files=len(names), files_with_words=len({h[0] for h in hits}), lines_with_words=len(hits),
                          lines_with_words_and_a_share_or_percent=sum(h[2] for h in hits),
                          where_share_or_percent=[f"{h[0]}:{h[1]}" for h in hits if h[2]])
    return out


# ------------------------------------------------------------------ report

def report(lab):
    windows, manifests, sums = read_lab(lab)
    stored = json.loads((ARTICLE / "data" / "SOURCES.json").read_text(encoding="utf-8"))["archives"]
    return dict(
        evidence_kind="recomputation of old logs (counts); reading of code and documents (texts); no new measurement",
        lab="experiments/article4-service-constraints-lab-v04 at commit 4a16641 (branch article4-external-analysis-v0.2)",
        archives=dict(files=len(sums), sha256_equal_to_SOURCES=sum(stored[s]["sha256"] == v for s, v in sums.items())),
        windows=len(windows),
        node_identity=node_identity(windows, manifests),
        violation_flags=violation_flags(windows),
        decision_reasons=decision_reasons(windows),
        requests_r07_r08=requests_r07_r08(windows),
        r02_reference_table=r02_reference_table(windows, json.loads((lab / "r02" / "plan.json").read_text(encoding="utf-8"))),
        table_before_window=table_before_window(windows),
        runner_status=runner_status(lab),
        quotes=check_quotes(lab),
        level_words=level_words(lab))


def dump(data):
    return json.dumps(json.loads(json.dumps(data, sort_keys=True)), indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lab", type=Path, help="article4-service-constraints-lab-v04 at commit 4a16641")
    ap.add_argument("--write", action="store_true", help="rebuild lab_records.json")
    args = ap.parse_args(argv)
    lab = find_lab(args.lab)
    if lab is None:
        print("the article 4 lab (branch article4-external-analysis-v0.2) is not available: nothing compared")
        return 2
    text = dump(report(lab))
    if args.write:
        STORED.write_text(text, encoding="utf-8", newline="\n")
        print("written", STORED.name)
        return 0
    same = STORED.read_text(encoding="utf-8") == text
    print("lab_records.json reproduced:" if same else "DIFFERENT from the stored file:", same)
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main())
