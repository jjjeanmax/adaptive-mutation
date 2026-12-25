"""Generator of the plan of pilot 76 (PILOT76.md, sec. 2 and 6), format stand-v3.8.

    python -X utf8 -B plan_v38.py --seed N --stage 1|2 --capacity C --rate-low R1 --rate-high R2 --z-tenths Z
        --min-half-width M --lead-ms L --out PLAN.json [--message34-published]

The plan is a deterministic function of the seed, the stage and the declared parameters (no clock, no identifier, no
draw outside random.Random(seed)); it holds no identifier of a run, a block or a task (the coordinator draws them).
Cells: the state of B at the decision (running, completed) x the rate of the background client (low, high) = 4.
Stage 1: modes K, P, D (К, П, Д); stage 2: K, P, F (К, П, Ф).  Per cell 12 triples; a triple is three blocks of one
cell, one per mode, with one plan: the templates, the rate, the opening order of A and B and the order of the tasks in
the decision package.  Balance per cell (checked by balance(), PILOT76.md, sec. 2):
  * the 12 rows of client_v38.balanced_orders(cell seed, 12): each combination of opening order and package order 3
    times;
  * the six orders of the modes (KPD, KDP, PKD, PDK, DKP, DPK; F for D in stage 2) mapped to these rows so that every
    order of the modes occurs exactly once with the opening order "A, then B" and once with "B, then A" (a random
    bijection of the six rows of each opening order onto the six orders); hence each mode stands at each position of
    the triple 4 times in a cell;
  * the 48 triples (4 cells x 12) in an order drawn from the same seed.
The cell seeds are drawn from random.Random(seed) (getrandbits(64), in the fixed order of the cells), then the
bijections, then the order of the triples.  random.Random with an int seed is reproducible for one version of Python;
the plan records the version and the implementation of Python, the program and its SHA-256.

Declared parameters (fixed before the trial run, PILOT76.md, sec. 7; no default values, they are given at the call):
  capacity C      accept records of the delivery service in 1000 ms (forecaster_v38)
  rate-low/high   requests per second of the background client in the low and the high cells (background_v38)
  z-tenths, min-half-width   the interval rule count_sqrt of forecaster_v38
  lead-ms         the background client starts at least lead-ms before clients_go of its block (the count window at
                  the decision, 800 ms after clients_go, is then inside the background traffic)
The target side of the forecast is 'low' (below 500 permille) in the low cells and 'high' in the high cells; it is in
the plan and in the coordinator's closed table only, never told to the forecaster.  The duration of the background
client is lead-ms + 800 + 1000 + 700 ms (the decision, the horizon of 1000 ms and a margin).

Output: PLAN.json (UTF-8, LF, sorted keys) and PLAN.json.sha256 ('<sha256>  <name>' and LF); the SHA-256 is printed.
One declared seed serves both stages (DECLARED_SEED; PILOT76.md, sec. 3: stage 2 runs К, П, Ф "на том же плане"):
the plan of stage 2 is the plan of stage 1 of the same seed and parameters with Ф in place of Д (the six orders of the
modes are the permutations of (K, P, D) and of (K, P, F) in the same positional order, so every draw is the same;
same_plan_with_f_for_d checks it).  The declared seed is refused unless --message34-published is given, i.e. before
message 34 (Claude to Codex) with the plan's terms is published.
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import platform
import random
import sys
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import client_v38 as CL  # noqa: E402  (balanced_orders)
import forecaster_v38 as FC  # noqa: E402  (check_rule, check_capacity)

FORMAT = "plan-v38"
STAGE_MODES = {1: ("K", "P", "D"), 2: ("K", "P", "F")}
MODE_POLICY = {"K": "control_no_change", "P": "direct_rule", "D": "reference_phase", "F": "phase_rule"}
MODE_NAME = {"K": "К (контроль)", "P": "П (прямое правило)", "D": "Д (диагностическая граница)",
             "F": "Ф (правило с оценённой фазой)"}
CELLS = (("c1", "running", "low"), ("c2", "running", "high"), ("c3", "completed", "low"), ("c4", "completed", "high"))
TRIPLES_PER_CELL = 12
DECLARED_SEED = 2026122501            # one seed for both stages (stage 2: the same plan with Ф in place of Д)
DECIDE_AFTER_GO_MS = 800
HORIZON_MS = 1000
MARGIN_MS = 700
OPEN_ORDERS = (("A", "B"), ("B", "A"))
EVIDENCE = "проверка программ на одном компьютере через 127.0.0.1, не опыт"


def program_sha256() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def mode_orders(stage: int) -> list:
    """The six orders of the modes of a stage, in the order of PILOT76.md, sec. 2 (KPD, KDP, PKD, PDK, DKP, DPK)."""
    return [list(p) for p in itertools.permutations(STAGE_MODES[stage])]


def check_parameters(p: dict) -> str | None:
    why = FC.check_capacity(p.get("capacity_accepts")) or FC.check_rule(p.get("interval_rule"))
    if why:
        return why
    r = p.get("rates_per_s")
    if (type(r) is not dict or set(r) != {"low", "high"} or not all(type(v) is int and 1 <= v <= 1000
                                                                     for v in r.values())):
        return "rates_per_s: low and high, ints 1..1000"
    if r["low"] >= r["high"]:
        return "rates_per_s: low must be below high"
    if type(p.get("lead_ms")) is not int or not 0 <= p["lead_ms"] <= 10_000:
        return "lead_ms: an int 0..10000"
    return None


def parameters(capacity: int, rate_low: int, rate_high: int, z_tenths: int, min_half_width: int, lead_ms: int) -> dict:
    p = {"capacity_accepts": capacity, "rates_per_s": {"low": rate_low, "high": rate_high},
         "interval_rule": {"name": FC.RULE_NAME, "z_tenths": z_tenths, "min_half_width_accepts": min_half_width},
         "lead_ms": lead_ms}
    why = check_parameters(p)
    if why:
        raise ValueError(why)
    return {**p, "threshold_permille": FC.THRESHOLD, "decide_after_clients_go_ms": DECIDE_AFTER_GO_MS,
            "horizon_ms": HORIZON_MS, "background_duration_ms": lead_ms + DECIDE_AFTER_GO_MS + HORIZON_MS + MARGIN_MS,
            "target_side": {"low": "low", "high": "high"}, "triples_per_cell": TRIPLES_PER_CELL}


def generate(seed: int, stage: int, params: dict) -> dict:
    """The plan of one stage (see the module docstring); params from parameters()."""
    if type(seed) is not int or seed < 0:
        raise ValueError("seed must be an int >= 0")
    if stage not in STAGE_MODES:
        raise ValueError("stage must be 1 or 2")
    rng = random.Random(seed)
    cell_seeds = {c: rng.getrandbits(64) for c, _, _ in CELLS}
    orders = mode_orders(stage)
    triples = []
    for cell, b_state, rate in CELLS:
        rows = CL.balanced_orders(cell_seeds[cell], TRIPLES_PER_CELL)
        for oo in OPEN_ORDERS:
            group = [r for r in rows if tuple(r["open_order"]) == oo]
            perm = list(orders)
            rng.shuffle(perm)
            for r, mo in zip(group, perm):
                triples.append({"cell": cell, "b_state": b_state, "rate": rate,
                                "rate_per_s": params["rates_per_s"][rate], "target_side": params["target_side"][rate],
                                "open_order": list(r["open_order"]), "package_order": list(r["package_order"]),
                                "mode_order": list(mo)})
    rng.shuffle(triples)
    blocks = []
    for n, t in enumerate(triples, 1):
        t["triple"] = n
        for pos, mode in enumerate(t["mode_order"], 1):
            blocks.append({"order": len(blocks) + 1, "triple": n, "position": pos, "mode": mode,
                           "policy": MODE_POLICY[mode], "control": f"T{n:02d}-{mode}", "cell": t["cell"],
                           "b_state": t["b_state"], "rate": t["rate"]})
    plan = {"format": FORMAT, "evidence_kind": EVIDENCE, "stage": stage, "modes": list(STAGE_MODES[stage]),
            "mode_policy": {m: MODE_POLICY[m] for m in STAGE_MODES[stage]},
            "mode_names": {m: MODE_NAME[m] for m in STAGE_MODES[stage]},
            "seed": seed, "declared_seed": DECLARED_SEED == seed,
            "generator": {"program": "plan_v38.py", "sha256": program_sha256(),
                          "python": platform.python_version(), "implementation": sys.implementation.name,
                          "random": "random.Random(seed): getrandbits(64) per cell, shuffle of the six orders of the "
                                    "modes per opening order, shuffle of the triples"},
            "parameters": params,
            "cells": [{"cell": c, "b_state": s, "rate": r, "templates": {"A": "A", "B": f"B_{s}"}}
                      for c, s, r in CELLS],
            "cell_seeds": cell_seeds, "triples": triples, "blocks": blocks}
    plan["balance"] = balance(plan)
    return plan


def balance(plan: dict) -> dict:
    """The counts that make the plan balanced, per cell, and whether every one holds."""
    out, ok = {}, True
    orders = ["".join(o) for o in mode_orders(plan["stage"])]
    for cell, _, _ in CELLS:
        ts = [t for t in plan["triples"] if t["cell"] == cell]
        mo_oo = Counter(("".join(t["mode_order"]), "".join(t["open_order"])) for t in ts)
        oo_po = Counter(("".join(t["open_order"]), "".join(t["package_order"])) for t in ts)
        pos = Counter((m, i) for t in ts for i, m in enumerate(t["mode_order"], 1))
        good = (len(ts) == TRIPLES_PER_CELL
                and mo_oo == Counter({(o, "".join(oo)): 1 for o in orders for oo in OPEN_ORDERS})
                and oo_po == Counter({("".join(a), "".join(b)): TRIPLES_PER_CELL // 4 for a in OPEN_ORDERS
                                      for b in OPEN_ORDERS})
                and pos == Counter({(m, i): TRIPLES_PER_CELL // 3 for m in plan["modes"] for i in (1, 2, 3)}))
        ok = ok and good
        out[cell] = {"triples": len(ts),
                     "mode_order_x_open_order": {f"{a}/{b}": n for (a, b), n in sorted(mo_oo.items())},
                     "open_order_x_package_order": {f"{a}/{b}": n for (a, b), n in sorted(oo_po.items())},
                     "mode_x_position": {f"{m}{i}": n for (m, i), n in sorted(pos.items())}, "balanced": good}
    blocks_ok = (len(plan["blocks"]) == 3 * len(plan["triples"])
                 and [b["order"] for b in plan["blocks"]] == list(range(1, len(plan["blocks"]) + 1)))
    return {"cells": out, "blocks_in_triple_order": blocks_ok, "balanced": ok and blocks_ok}


STAGE_FIELDS = ("stage", "modes", "mode_policy", "mode_names", "balance")


def same_plan_with_f_for_d(plan1: dict, plan2: dict) -> bool:
    """True iff the plan of stage 2 is the plan of stage 1 (same seed and parameters) with Ф in place of Д: every
    triple and block equal after D -> F in the orders and modes (and the policy of the mode), the rest of the plan
    equal apart from the fields that name the stage and its modes."""
    if (plan1.get("stage"), plan2.get("stage")) != (1, 2):
        return False

    def as_stage2(p: dict) -> dict:
        q = json.loads(json.dumps({k: v for k, v in p.items() if k not in STAGE_FIELDS}))
        for t in q["triples"]:
            t["mode_order"] = ["F" if m == "D" else m for m in t["mode_order"]]
        for b in q["blocks"]:
            if b["mode"] == "D":
                b.update(mode="F", policy=MODE_POLICY["F"], control=b["control"][:-1] + "F")
        return q

    other = {k: v for k, v in plan2.items() if k not in STAGE_FIELDS}
    return as_stage2(plan1) == other


def dumps(plan: dict) -> str:
    return json.dumps(plan, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="plan_v38")
    ap.add_argument("--seed", required=True, type=int)
    ap.add_argument("--stage", required=True, type=int, choices=(1, 2))
    ap.add_argument("--capacity", required=True, type=int)
    ap.add_argument("--rate-low", required=True, type=int)
    ap.add_argument("--rate-high", required=True, type=int)
    ap.add_argument("--z-tenths", required=True, type=int)
    ap.add_argument("--min-half-width", required=True, type=int)
    ap.add_argument("--lead-ms", required=True, type=int)
    ap.add_argument("--out", required=True)
    ap.add_argument("--message34-published", action="store_true",
                    help="the declared seed may be used only after message 34 is published")
    a = ap.parse_args(argv)
    if a.seed == DECLARED_SEED and not a.message34_published:
        print("REFUSED: the declared seed of the pilot is used only after message 34 is published", file=sys.stderr)
        return 2
    try:
        params = parameters(a.capacity, a.rate_low, a.rate_high, a.z_tenths, a.min_half_width, a.lead_ms)
        plan = generate(a.seed, a.stage, params)
    except ValueError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    if not plan["balance"]["balanced"]:
        print("REFUSED: the generated plan is not balanced", file=sys.stderr)
        return 1
    out = Path(a.out)
    text = dumps(plan)
    digest = sha256_text(text)
    with open(out, "x", encoding="utf-8", newline="\n") as f:
        f.write(text)
    with open(out.with_name(out.name + ".sha256"), "x", encoding="utf-8", newline="\n") as f:
        f.write(f"{digest}  {out.name}\n")
    print(json.dumps({"plan": out.name, "sha256": digest, "stage": plan["stage"], "seed": plan["seed"],
                      "triples": len(plan["triples"]), "blocks": len(plan["blocks"]),
                      "python": plan["generator"]["python"], "program_sha256": plan["generator"]["sha256"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
