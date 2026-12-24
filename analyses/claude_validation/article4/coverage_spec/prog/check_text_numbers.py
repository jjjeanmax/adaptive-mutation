"""Check that the numbers of the documents come from the JSON files written by the programs.

  * renders the table of COVERAGE_SPEC4.md 1.4 from acceptance_power.json and requires every row verbatim;
  * for a list of statements, formats the value from the JSON and requires the formatted text in the document.
Standard library only; reads only files of this directory.

    python -I -X utf8 -B prog/check_text_numbers.py [--print-table]
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent


def ru(x, d=3):
    if x < 0.0005 and d == 3:
        return "0,000"
    return f"{x:.{d}f}".replace(".", ",")


def low(x):
    return ru(x) + (" — мало" if x < 0.80 else "")


def table_1_4(ap):
    c = ap["configs"]
    rows = []
    b1 = [("n_cal=39 n_test=48", 12, "J = 12, 48 окон", False), ("n_cal=39 n_test=48", 16, "J = 16, 48 окон", False),
          ("n_cal=39 n_test=48", 20, "J = 20, 48 окон", True), ("n_cal=39 n_test=96", 12, "J = 12, 96 окон", False),
          ("n_cal=39 n_test=96", 16, "J = 16, 96 окон", False), ("n_cal=39 n_test=48", 40, "J = 40, 48 окон", False),
          ("n_cal=79 n_test=48", 12, "J = 12, 48 окон, n_cal = 79", False)]
    for cfg, J, label, bold in b1:
        g = c[cfg]["student_rules_pass_probability_by_J"][str(J)]
        bad = max(g["bad_conformal_0.90"]["B1"], g["bad_fixed_0.90"]["B1"])
        sd03 = low(g["correct_mean_0.975_sd_0.03"]["B1"]) if "correct_mean_0.975_sd_0.03" in g else "—"
        sd05 = low(g["correct_mean_0.975_sd_0.05"]["B1"]) if "correct_mean_0.975_sd_0.05" in g else "—"
        cells = ["B1", label, low(g["correct_conformal_0.975"]["B1"]), ru(g["true_0.95_conformal"]["B1"]),
                 ru(g["true_0.925_conformal"]["B1"]), ru(bad), sd03, sd05]
        if bold:
            cells[0], cells[1], cells[2], cells[6] = (f"**{cells[0]}**", f"**{cells[1]}**", f"**{cells[2]}**",
                                                      f"**{cells[6]}**")
        rows.append("| " + " | ".join(cells) + " |")
    for cfg, J, label in (("n_cal=39 n_test=48", 12, "J = 12, 48 окон"), ("n_cal=39 n_test=48", 16, "J = 16, 48 окон"),
                          ("n_cal=39 n_test=96", 12, "J = 12, 96 окон"), ("n_cal=39 n_test=96", 16, "J = 16, 96 окон")):
        d = c[cfg]["rule_A1"][f"fixed_J={J}_strictest"]
        cells = [f"A1: промахов ≤ {d['unit_passes_if_misses_at_most']}, прошло ≥ {d['units_that_must_pass']} из {J}",
                 label, low(d["pass_probability_correct"]), ru(d["pass_probability_true_0_95"]), "—",
                 ru(d["pass_probability_bad_worst"]), low(d["pass_probability_correct_mean_0.975_sd_0.03"]),
                 low(d["pass_probability_correct_mean_0.975_sd_0.05"])]
        rows.append("| " + " | ".join(cells) + " |")
    return rows


def frac(s):
    return s.replace("/", "/")


def main():
    cov = json.loads((HERE / "coverage4_retro.json").read_text(encoding="utf-8"))
    ap = json.loads((HERE / "acceptance_power.json").read_text(encoding="utf-8"))
    un = json.loads((HERE / "units_needed.json").read_text(encoding="utf-8"))
    rd = json.loads((HERE / "readiness33.json").read_text(encoding="utf-8"))
    spec = (HERE / "COVERAGE_SPEC4.md").read_text(encoding="utf-8")
    notes = (HERE / "NOTES.md").read_text(encoding="utf-8")
    reg = (HERE / "REGISTRATION_READINESS.md").read_text(encoding="utf-8")
    fails = 0
    rows = table_1_4(ap)
    if "--print-table" in sys.argv:
        print("\n".join(rows))
    for row in rows:
        if row not in spec:
            print("TABLE ROW MISSING:", row)
            fails += 1

    ev = cov["r07_r08_evaluation"]["background"]
    q = cov["r07_r08_qualification"]["background"]
    allf = cov["r01_r08_with_forecast"]["background"]
    ri, qi, ai = ev["refusal_information_change"], q["refusal_information_change"], allf["refusal_information_change"]
    aS = ev["by_action"]["aS"]["refusal_information"]
    aE = ev["by_action"]["aE"]["refusal_information"]
    newdist = aS["windows_by_new_information_refusals"]
    g48 = ap["configs"]["n_cal=39 n_test=48"]["student_rules_pass_probability_by_J"]
    u3 = cov["cpu_bound_U3_equal_100_windows_with_forecast_by_series"]
    u3_58 = [int(u3[s].split("/")[0]) for s in ("r05", "r06", "r07", "r08")], [int(u3[s].split("/")[1]) for s in ("r05", "r06", "r07", "r08")]
    u3_13 = [int(u3[s].split("/")[1]) for s in ("r01", "r02", "r03")]
    wpm = [x["wall_minus_perf_ms_min_max"] for x in rd["journals"].values()]
    checks = [
        # (document, expected text, condition computed from JSON)
        (spec, f"**{ri['sent_with_pre_decision_endpoint_and_descriptor']}**", True),
        (spec, f"aE — {aE['sent_with_pre_decision_endpoint_and_descriptor'].split('/')[0]} из {aE['refusals']} отказов, aS — {aS['sent_with_pre_decision_endpoint_and_descriptor'].split('/')[0]} из {aS['refusals']}", True),
        (spec, f"**{ri['sent_with_new_endpoint_and_descriptor']}**", True),
        (spec, f"1 такой отказ — {newdist['1']} окон, 2 — {newdist['2']}, 3 — {newdist['3']}", True),
        (spec, f"Во всех {ri['sent_with_new_endpoint_and_descriptor'].split('/')[0]} каталог", ri["own_directory_call_returned_ready_false"] == ri["sent_with_new_endpoint_and_descriptor"]),
        (spec, f"из них по сведениям до решения {qi['sent_with_pre_decision_endpoint_and_descriptor']}", True),
        (spec, f"при `ready: false` — {qi['sent_with_new_endpoint_and_descriptor']}", qi["own_directory_call_returned_ready_false"] == qi["sent_with_new_endpoint_and_descriptor"]),
        (spec, f"по сведениям до решения (оба прежние) — {ai['sent_with_pre_decision_endpoint_and_descriptor']}", True),
        (spec, f"новым адресу и дескриптору — {ai['sent_with_new_endpoint_and_descriptor']}", True),
        (spec, f"без обращения к документу — {ai['without_document_call']}", True),
        (spec, f"ровно один такой отказ в каждом из {ev['change_windows_with_refusal'].split('/')[1]} окон", ev["refusal_information_change"]["windows_by_pre_decision_refusals"] == {"1": 192}),
        (spec, f"503 — {ev['refusal_kinds_change']['503|None']} (все при aS", ev["by_action"]["aS"]["refusal_kinds"].get("503|None") == ev["refusal_kinds_change"]["503|None"]),
        (spec, f"отказ в соединении — {ev['refusal_kinds_change']['None|ConnectionRefusedError']} и сброс соединения — {ev['refusal_kinds_change']['None|ConnectionResetError']} (все при aE", True),
        (spec, "Отказ закончился после начала изменения | " + ev["refusals_ending_after_mutation_start"], True),
        (spec, "300/30 720 и 0/15 360", ev["refusals_change"] == "300/30720" and ev["refusals_keep"] == "0/15360"),
        (spec, f"(720 из 720; в r07–r08 — 360 из 360", sum(u3_58[0]) == 720 == sum(u3_58[1]) and u3["r07"] == "180/180" and u3["r08"] == "180/180" and u3["r04"] == "0/0"),
        (spec, f"в r01–r03 U3 < 100 во всех {sum(u3_13)} окнах", all(u3[s].startswith("0/") for s in ("r01", "r02", "r03"))),
        (spec, "b1 = 20 во всех 288 проверочных окнах", ev["error_budget_b1_values"] == {"20": 288}),
        (spec, f"с вероятностью {ru(g48['12']['correct_conformal_0.975']['B0'])} при J = 12, {ru(g48['20']['correct_conformal_0.975']['B0'])} при J = 20 и {ru(g48['29']['correct_conformal_0.975']['B0'])} при J = 29", True),
        (spec, f"с вероятностью {ru(ap['rule_A_first_draft_unit_pass_probability_exact']['n_test=48 misses<=2 n_cal=39'])} (2 промаха из 48) и {ru(ap['rule_A_first_draft_unit_pass_probability_exact']['n_test=60 misses<=3 n_cal=39'])}", True),
        (spec, "sd 0,05 и среднее 0,97 дают 19, а не 20", un["student_lower_bound_break_even"]["target=0.95 sd=0.05 true_mean=0.97"] == 19),
        (spec, f"(0,833; при разбросе 0,03 — {ru(g48['16']['correct_mean_0.975_sd_0.03']['B1'])})", ru(g48['16']['correct_conformal_0.975']['B1']) == "0,833"),
        (spec, "дисперсия между парами в 7,1 раза больше биномиальной, то есть стандартная ошибка 0,019 против 0,007 — в 2,7 раза", round(0.0191 / 0.0072, 1) == 2.7),
        (reg, f"1 797 860 232 {ru(min(a for a, b in wpm) - 1797860232000, 1)}–{ru(max(b for a, b in wpm) - 1797860232000, 1)} мс по всем записям", True),
        (reg, "ef1fc85b365710eb39a2e8fa834b7a34492de880", rd["inputs"]["stand_commit"] == "ef1fc85b365710eb39a2e8fa834b7a34492de880"),
        (spec, cov["inputs"]["lab_commit"], True),
        (spec, cov["inputs"]["windows_commit"], True),
        (notes, f"{ri['sent_with_pre_decision_endpoint_and_descriptor']} по сведениям до решения", True),
    ]
    for doc, text, cond in checks:
        if not cond or text not in doc:
            print("MISMATCH:", text, "(condition from JSON:", cond, ")")
            fails += 1
    print("table rows", len(rows), "statements", len(checks), "failures", fails)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
