"""Table of expectations of pilot 76 by cell and pair of modes (PILOT76.md ред. 4, sec. 4; Codex message 78).

    python -X utf8 -B expected_v38.py [--write | --check]
    (from any directory; --write creates expected_v38.json and expected_v38.md next to this program, --check compares
     them with a recomputation byte for byte; without an option the JSON is printed)

Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт.  The table is a model of the design,
not a result: it is derived only from the two frozen results of group plan76 of freeze76.json,
../pilot76/enum76_r3_result.json (the frozen decide of loop_v35.py enumerated in a separate interpreter) and
../pilot76/zeros76_r4_result.json (the two kinds of zeros), whose SHA-256 must equal the sums of freeze76.json
(otherwise Refused).  decide is not called here.

Cells (plan_v38.CELLS): c1 B running, low rate; c2 B running, high rate; c3 B completed, low rate; c4 B completed,
high rate (the target side of the forecast is the side of the rate).  Modes: К control_no_change (K), П direct_rule (P),
Ф phase_rule (F, stage 2), Д reference_phase (D, stage 1; the same function as phase_rule, enum76_r3:
check_reference_equals_phase, reading the reference).  Per cell and mode, with the correct label (F) or the
reference (D): the rotation of A and of B, the outcome of B and of A and the price of the change for A (410
refusals and renewals: one each where the mode rotates A, a parameter of the scenario, PILOT76.md, sec. 2; A loss is
this pair, and the recount checks it by each of the two measures).  Per pair
of modes and measure (B outcome, A loss, A outcome): expected difference or no difference, and the kind of zero
(zeros76_r4): zero_by_construction (holds for every label), zero_only_with_correct_label (holds only when the label
of F is the reference; for D, whose input is the diagnostic reference of the closed plan, it holds while that
reference equals the reference of the journal, reference_v38), or difference.  The same table with the price of the
change set to zero is given apart.

The two statements of Codex message 78 are checked on these data and recorded with the result of the check:
  price_zero  — with zero price and correct labels П and Ф are equivalent on the outcome of B (and on every measure);
  price_declared — with a non-zero price an advantage of Ф over П can concern only the load on A (the losses of A),
                   never the outcome of B or of A.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PILOT = HERE.parent / "pilot76"
ENUM = PILOT / "enum76_r3_result.json"
ZEROS = PILOT / "zeros76_r4_result.json"
FREEZE = PILOT / "freeze76.json"
OUT_JSON = HERE / "expected_v38.json"
OUT_MD = HERE / "expected_v38.md"
REPO_PREFIX = "analyses/claude_validation/common/pilot76/"
FORMAT = "expected-v38"
EVIDENCE = "проверка программ на одном компьютере через 127.0.0.1, не опыт"
CELLS = (("c1", "running", "low"), ("c2", "running", "high"), ("c3", "completed", "low"), ("c4", "completed", "high"))
ENUM_B = {"running": "running", "completed": "finished"}
ENUM_MODE = {"K": "control", "P": "direct", "F": "phase", "D": "diag_ref"}
STAGE_MODES = {1: ("K", "P", "D"), 2: ("K", "P", "F")}
PAIRS = {1: (("K", "P"), ("K", "D"), ("P", "D")), 2: (("K", "P"), ("K", "F"), ("P", "F"))}
MEASURES = ("B_outcome", "A_loss", "A_outcome")
MODE_RU = {"K": "К", "P": "П", "F": "Ф", "D": "Д"}
STATEMENTS = {
    "price_zero": "При нулевой цене и верных метках эквивалентность П и Ф по исходу B ожидаема (сообщение 78)",
    "price_declared": "При ненулевой цене преимущество может касаться только нагрузки на A (сообщение 78)",
}


class Refused(Exception):
    pass


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def program_sha256() -> str:
    return sha(Path(__file__).read_bytes())


def frozen_sources() -> dict:
    """The two sources with their SHA-256 checked against freeze76.json (Refused on a difference)."""
    entries = {e["path"]: e for e in json.loads(FREEZE.read_text(encoding="utf-8"))["entries"]}
    out = {}
    for p in (ENUM, ZEROS):
        data = p.read_bytes()
        e = entries.get(REPO_PREFIX + p.name)
        if e is None or e["sha256"] != sha(data):
            raise Refused(f"{p.name}: SHA-256 differs from freeze76.json (or not listed)")
        out[p.name] = {"path": REPO_PREFIX + p.name, "sha256": sha(data), "group": e["group"], "data": json.loads(data)}
    return out


def _mode_row(cell_enum: dict, mode: str, price: bool) -> dict:
    act = cell_enum["actions"][ENUM_MODE[mode]]
    o = cell_enum["outcomes"][ENUM_MODE[mode]]
    a410 = o["A_refusals"] if price else 0
    return {"rotation_A": act["A"] == "switch_variant", "rotation_B": act["B"] == "switch_variant",
            "B_outcome": o["B_outcome"], "A_outcome": o["A_outcome"], "A_refusals_410": a410,
            "A_renewals": o["A_renewals"] if price else 0}


def _differs(x: dict, y: dict, meas: str) -> bool:
    if meas == "A_loss":
        return (x["A_refusals_410"], x["A_renewals"]) != (y["A_refusals_410"], y["A_renewals"])
    return x[meas] != y[meas]


def table() -> dict:
    src = frozen_sources()
    enum, zeros = src[ENUM.name]["data"], src[ZEROS.name]["data"]
    if not (enum.get("check_reference_equals_phase") and enum.get("check_direct_ignores_label")):
        raise Refused("enum76_r3_result.json: the checks of the enumeration do not hold")
    ecells = {(c["load"], c["B"]): c for c in enum["cells_correct_labels"]}
    zcells = {(c["load"], c["B"]): c for c in zeros["cells"]}
    stages = {}
    for stage in (1, 2):
        cells = {}
        for cell, b_state, rate in CELLS:
            ce, cz = ecells[(rate, ENUM_B[b_state])], zcells[(rate, ENUM_B[b_state])]
            modes = {m: _mode_row(ce, m, True) for m in STAGE_MODES[stage]}
            zero_price = {m: _mode_row(ce, m, False) for m in STAGE_MODES[stage]}
            pairs, pairs0 = {}, {}
            for mx, my in PAIRS[stage]:
                zkey = f"{mx}-{my}".replace("D", "F")
                entry = {}
                for meas in MEASURES:
                    z = cz["pairs"][zkey][meas]
                    kind = z["zero_kind"]
                    if mx == "D" or my == "D":
                        kind = "zero_with_the_reference_label" if kind == "zero_only_with_correct_label" else kind
                    diff = _differs(modes[mx], modes[my], meas)
                    if diff != z["differs_correct_label"]:
                        raise Refused(f"{cell} {mx}-{my} {meas}: the outcomes of enum76_r3 and the zeros of zeros76_r4 "
                                      "disagree")
                    entry[meas] = {"expected": "difference" if diff else "no_difference", "zero_kind": kind,
                                   "differs_for_some_label": z["differs_some_label"]}
                pairs[f"{mx}-{my}"] = entry
                pairs0[f"{mx}-{my}"] = {meas: "difference" if _differs(zero_price[mx], zero_price[my], meas)
                                        else "no_difference" for meas in MEASURES}
            cells[cell] = {"b_state": b_state, "rate": rate, "target_side": rate,
                           "forecast_target_permille": ce["forecast_target_permille"], "modes": modes, "pairs": pairs,
                           "price_zero": {"modes": zero_price, "pairs": pairs0},
                           "phase_with_correct_label_equals_reference": ce["phase_correct_equals_diag_ref"]}
        stages[str(stage)] = {"modes": list(STAGE_MODES[stage]), "pairs": [f"{a}-{b}" for a, b in PAIRS[stage]],
                              "cells": cells}
    s2 = stages["2"]["cells"]
    checks = {
        "price_zero": all(c["price_zero"]["pairs"]["P-F"][m] == "no_difference" for c in s2.values() for m in MEASURES),
        "price_zero_B_outcome": all(c["price_zero"]["pairs"]["P-F"]["B_outcome"] == "no_difference"
                                    for c in s2.values()),
        "price_declared": all(c["pairs"]["P-F"][m]["expected"] == "no_difference" for c in s2.values()
                              for m in ("B_outcome", "A_outcome")),
        "price_declared_A_loss_cells": sorted(k for k, c in s2.items()
                                              if c["pairs"]["P-F"]["A_loss"]["expected"] == "difference"),
    }
    zero_kinds = {"zero_by_construction": [], "zero_only_with_correct_label": [], "difference": []}
    for cell, c in s2.items():
        for pair, entry in c["pairs"].items():
            for meas, x in entry.items():
                zero_kinds[x["zero_kind"]].append(f"{cell} {pair} {meas}")
    es = enum["errors_summary"]
    return {"format": FORMAT, "evidence_kind": EVIDENCE,
            "program": {"name": "expected_v38.py", "sha256": program_sha256()},
            "sources": {k: {x: v[x] for x in ("path", "sha256", "group")} for k, v in src.items()},
            "model": "model of the design (enum76_r3.py, docstring): a rotation of A before its next part costs one "
                     "410 and one renewal and A is delivered; a rotation of a running B stops it "
                     "(not_delivered_confirmed); a rotation of a completed B changes nothing; full reconciliation; "
                     "otherwise the pilot records the position 'after' or unknown and the expectation does not apply",
            "A_loss_measures": {"measures": ["refusals_410", "renewals"],
                                "rule": "A_loss is the pair (A_refusals_410, A_renewals) of a mode; the recount "
                                        "(evaluate_v38.against_expectations) checks the expectation of A_loss by each "
                                        "measure apart"},
            "statements_message_78": {k: {"text": v, "holds_on_the_table": checks[k]} for k, v in STATEMENTS.items()},
            "checks": checks, "stages": stages, "zero_kinds_stage_2": zero_kinds,
            "label_errors_stage_2": {"combinations": enum["label_combinations"],
                                     "P_F_differ_B_outcome_or_A_loss": es["direct_vs_phase_any_outcome_or_loss_n"],
                                     "P_F_differ_B_outcome": es["direct_vs_phase_B_outcome_differs_n"],
                                     "P_F_differ_A_loss": es["direct_vs_phase_A_loss_differs_n"],
                                     "low_load_any_difference": es["low_load_any_difference"]},
            "cell_counts_stage_2": zeros["cell_counts"]}


def _yn(x: bool) -> str:
    return "да" if x else "нет"


def markdown(t: dict) -> str:
    kinds = {"zero_by_construction": "0 (i)", "zero_only_with_correct_label": "0 (ii)",
             "zero_with_the_reference_label": "0 (ii, эталон)", "difference": "различие"}
    out = ["# Таблица ожиданий пилота 76 (expected_v38.py)", "",
           "Модель замысла, не результат: выведено из `enum76_r3_result.json` и `zeros76_r4_result.json` (группа "
           "plan76 "
           "`freeze76.json`, суммы сверены). Вид доказательства: " + EVIDENCE + ".", "",
           "Обозначения: смена A / смена B / исход B / 410 и продления у A; «0 (i)» — нуль по построению (при любой "
           "метке), «0 (ii)» — нуль только при верной метке Ф; для Д (вход — эталон закрытого плана) — пока эталон "
           "плана равен эталону журнала. A_loss — пара (число 410, число продлений) у A; слой пересчёта сверяет его "
           "с наблюдением по каждой величине отдельно (`evaluate_v38.against_expectations`).", ""]
    for stage in ("1", "2"):
        st = t["stages"][stage]
        ms = st["modes"]
        out.append(f"## Этап {stage}: {', '.join(MODE_RU[m] for m in ms)}")
        out.append("")
        out.append("| Ячейка | " + " | ".join(MODE_RU[m] for m in ms) + " | "
                   + " | ".join(p.replace(p[0], MODE_RU[p[0]], 1).replace(p[-1], MODE_RU[p[-1]])
                                for p in st["pairs"]) + " |")
        out.append("|---|" + "---|" * (len(ms) + len(st["pairs"])))
        for cell, c in st["cells"].items():
            mcol = []
            for m in ms:
                x = c["modes"][m]
                mcol.append(f"{_yn(x['rotation_A'])} / {_yn(x['rotation_B'])} / `{x['B_outcome']}` / "
                            f"{x['A_refusals_410']} и {x['A_renewals']}")
            pcol = []
            for p in st["pairs"]:
                e = c["pairs"][p]
                pcol.append("; ".join(f"{meas}: {kinds[e[meas]['zero_kind']]}" for meas in MEASURES))
            out.append(f"| {cell} ({c['b_state']}, {c['rate']}) | " + " | ".join(mcol) + " | " + " | ".join(pcol)
                       + " |")
        out.append("")
    ch = t["checks"]
    out += ["## Утверждения сообщения 78", "",
            f"* {STATEMENTS['price_zero']}: {_yn(ch['price_zero'])} (при нулевой цене П и Ф не различаются ни по одной "
            "величине ни в одной ячейке при верных метках).",
            f"* {STATEMENTS['price_declared']}: {_yn(ch['price_declared'])} (при объявленной цене П и Ф различаются "
            f"только потерями A, ячейки {', '.join(ch['price_declared_A_loss_cells'])}).", "",
            f"Ошибки метки (этап 2): из {t['label_errors_stage_2']['combinations']} сочетаний П и Ф различаются по "
            f"исходу B или потерям A в {t['label_errors_stage_2']['P_F_differ_B_outcome_or_A_loss']} (по исходу B — "
            f"{t['label_errors_stage_2']['P_F_differ_B_outcome']}, по потерям A — "
            f"{t['label_errors_stage_2']['P_F_differ_A_loss']}).", ""]
    return "\n".join(out)


def texts() -> tuple[str, str]:
    t = table()
    return json.dumps(t, ensure_ascii=False, sort_keys=True, indent=1) + "\n", markdown(t)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="expected_v38")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    try:
        js, md = texts()
    except (Refused, OSError, KeyError, ValueError) as exc:
        print(f"REFUSED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if a.write:
        for p, x in ((OUT_JSON, js), (OUT_MD, md)):
            with open(p, "x", encoding="utf-8", newline="\n") as f:
                f.write(x)
        print(json.dumps({"json": OUT_JSON.name, "sha256": sha(js.encode("utf-8")), "md": OUT_MD.name,
                          "md_sha256": sha(md.encode("utf-8"))}))
        return 0
    if a.check:
        same = [p.is_file() and p.read_bytes() == x.encode("utf-8") for p, x in ((OUT_JSON, js), (OUT_MD, md))]
        print(f"{OUT_JSON.name}: {'same' if same[0] else 'DIFFERS'}; {OUT_MD.name}: {'same' if same[1] else 'DIFFERS'}")
        return 0 if all(same) else 1
    sys.stdout.write(js)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
