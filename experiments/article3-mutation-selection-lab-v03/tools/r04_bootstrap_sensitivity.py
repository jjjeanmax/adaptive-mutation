"""Reproduce Article 3 v0.7.4 Table 13a from the frozen family outcomes.

This is an additional, retrospective sensitivity calculation. It conditions on
the completed blocks and observed verifiability; it neither reruns the stopping
rule nor establishes nominal coverage after data-dependent stopping. No outcome
is imputed, and an abstention is not converted into a defined relevance.

The original family sampler, ordering, RNG and percentile positions follow
``r04_analysis.contrast``. The other samplers use the article's seed 20261109,
reset separately for each contrast and scheme. This module does not modify or
execute the frozen collection code.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import random


CONTRASTS = (("PI_phase", "Prule"), ("PI_phase", "Pstate"), ("PI_phase", "PI_obs"))
DEFAULT_BOOTSTRAP = 10000
DEFAULT_ORIGINAL_SEED = 20261108
DEFAULT_SENSITIVITY_SEED = 20261109


def pair_table(rows, protocol, first, second):
    """Keep all declared families, including their undefined outcomes."""
    case_rows = protocol["cases"]
    cases = {item["id"]: item.get("agent", True) for item in case_rows}
    if len(cases) != len(case_rows):
        raise ValueError("duplicate protocol case")
    families = defaultdict(dict)
    for row in rows:
        case, block, policy = row["case"], row["block"], row["policy"]
        if case not in cases or type(block) is not int or block < 0:
            raise ValueError("unexpected case or block")
        if row["relevant"] is not None and type(row["relevant"]) is not bool:
            raise ValueError("relevance must be boolean or null")
        family = families[(case, block)]
        if policy in family:
            raise ValueError("duplicate policy within family")
        family[policy] = row
    records = []
    for (case, block), family in sorted(families.items()):
        if first not in family or second not in family:
            raise ValueError("missing member of policy pair")
        a, b = family[first], family[second]
        eligible = bool(cases[case]) and a["relevant"] is not None and b["relevant"] is not None
        records.append({"case": case, "block": block, "agent": bool(cases[case]),
                        "first_relevant": a["relevant"], "second_relevant": b["relevant"],
                        "first_action": a["action"], "second_action": b["action"],
                        "jointly_verifiable": eligible,
                        "difference": int(a["relevant"]) - int(b["relevant"]) if eligible else None})
    blocks = sorted({item["block"] for item in records})
    if any({item["case"] for item in records if item["block"] == block} != set(cases) for block in blocks):
        raise ValueError("incomplete declared block")
    return records


def percentile(values):
    """The article's no-interpolation order statistics, as in r04_analysis."""
    if len(values) < 40:
        raise ValueError("at least 40 bootstrap replicates required")
    ordered = sorted(values)
    return [ordered[int(.025 * len(ordered))], ordered[int(.975 * len(ordered)) - 1]]


def resample(records, scheme, bootstrap, seed):
    """Resample families, families within cases, or complete observed blocks."""
    if type(bootstrap) is not int or bootstrap < 40:
        raise ValueError("at least 40 bootstrap replicates required")
    if scheme not in ("families", "within_cases", "whole_blocks"):
        raise ValueError("unknown resampling scheme")
    eligible = [item for item in records if item["jointly_verifiable"]]
    if not eligible:
        raise ValueError("no jointly verifiable families")
    # pair_table has the same sorted (case, block) order as r04_analysis.
    diffs = [item["difference"] for item in eligible]
    strata = defaultdict(list)
    block_totals = {block: [0, 0] for block in sorted({item["block"] for item in records})}
    for item in eligible:
        strata[item["case"]].append(item["difference"])
        block_totals[item["block"]][0] += item["difference"]
        block_totals[item["block"]][1] += 1
    groups = [strata[case] for case in sorted(strata)]
    block_values = list(block_totals.values())
    rng = random.Random(seed)
    estimates, denominators = [], []
    for _ in range(bootstrap):
        if scheme == "families":
            numerator = sum(diffs[rng.randrange(len(diffs))] for _ in diffs)
            denominator = len(diffs)
        elif scheme == "within_cases":
            numerator = sum(sum(group[rng.randrange(len(group))] for _ in group) for group in groups)
            denominator = len(diffs)
        else:
            sampled = [block_values[rng.randrange(len(block_values))] for _ in block_values]
            numerator = sum(item[0] for item in sampled)
            denominator = sum(item[1] for item in sampled)
            if denominator == 0:
                # Discarding/resampling this draw would silently change the law.
                raise ValueError("undefined zero-denominator block replicate")
        estimates.append(numerator / denominator)
        denominators.append(denominator)
    return {"scheme": scheme, "seed": seed, "bootstrap": bootstrap,
            "percentile_positions_one_based": [int(.025 * bootstrap) + 1, int(.975 * bootstrap)],
            "central_95_percent_range": percentile(estimates),
            "sampled_joint_denominator_min": min(denominators),
            "sampled_joint_denominator_max": max(denominators)}


def calculate(rows, protocol, bootstrap=DEFAULT_BOOTSTRAP,
              original_seed=DEFAULT_ORIGINAL_SEED, sensitivity_seed=DEFAULT_SENSITIVITY_SEED):
    out = {"schema_version": 1, "kind": "article3_v074_table13a_additional_resampling_sensitivity",
           "status": "additional_retrospective_calculation_not_confirmatory",
           "conditional_on": "completed blocks and observed joint verifiability",
           "nominal_coverage_after_stopping_established": False,
           "stopping_rule_replayed": False, "unknown_outcomes_imputed": False,
           "protocol_stopping_rule": protocol.get("stopping_rule"), "contrasts": []}
    for first, second in CONTRASTS:
        records = pair_table(rows, protocol, first, second)
        eligible = [item for item in records if item["jointly_verifiable"]]
        if not eligible:
            raise ValueError("no jointly verifiable families")
        counts = {item["id"]: 0 for item in protocol["cases"]}
        for item in eligible:
            counts[item["case"]] += 1
        result = {"first": first, "second": second, "family_count": len(records),
                  "completed_blocks": len({item["block"] for item in records}),
                  "jointly_verifiable_pairs": len(eligible), "jointly_verifiable_by_case": counts,
                  "delta_R": sum(item["difference"] for item in eligible) / len(eligible),
                  "pair_table": records,
                  "schemes": [resample(records, "families", bootstrap, original_seed),
                              resample(records, "within_cases", bootstrap, sensitivity_seed),
                              resample(records, "whole_blocks", bootstrap, sensitivity_seed)]}
        out["contrasts"].append(result)
    return out


def analyse(series_dir, **kwargs):
    series = Path(series_dir)
    summary_raw = (series / "summary.json").read_bytes()
    protocol_raw = (series / "protocol.json").read_bytes()
    summary, protocol = json.loads(summary_raw), json.loads(protocol_raw)
    if summary.get("invalid_episodes") != 0 or summary.get("verification_issues"):
        raise ValueError("series has invalid episodes or verification issues")
    if summary.get("episodes") != len(summary["rows"]):
        raise ValueError("episode count does not match saved rows")
    result = calculate(summary["rows"], protocol, **kwargs)
    result["inputs"] = {"summary.json": hashlib.sha256(summary_raw).hexdigest(),
                        "protocol.json": hashlib.sha256(protocol_raw).hexdigest()}
    result["source_sha256_raw"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("series_dir")
    parser.add_argument("--json", type=Path)
    parser.add_argument("--bootstrap", type=int, default=DEFAULT_BOOTSTRAP)
    parser.add_argument("--original-seed", type=int, default=DEFAULT_ORIGINAL_SEED)
    parser.add_argument("--sensitivity-seed", type=int, default=DEFAULT_SENSITIVITY_SEED)
    args = parser.parse_args()
    result = analyse(args.series_dir, bootstrap=args.bootstrap,
                     original_seed=args.original_seed, sensitivity_seed=args.sensitivity_seed)
    raw = json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    if args.json:
        # A new result is explicit; existing collected or derived bytes are never replaced.
        with args.json.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(raw)
    print(raw)


if __name__ == "__main__":
    main()
