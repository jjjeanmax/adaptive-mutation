"""Recount synthetic EBAW decisions and compare them with ebaw130_result.json.

Run python -B ebaw130.py PATH_TO_ZIP. Add --print-only to emit a fresh summary.
Source: Dmytro Prokopovych-Tkachenko, EBAW-SOC-Synth 1.0.0, CC BY 4.0,
https://doi.org/10.5281/zenodo.23246133. No network I/O or archive extraction.
The target drift time is retrospective ground truth, never an estimator input.
"""
import argparse
from collections import Counter, defaultdict
import csv
from decimal import Decimal
import hashlib
import io
import json
from pathlib import Path
import zipfile


SHA256 = "9367073dd3538ea417802d828f59a7577576dce505f361eb23958d73138e0dad"
ROOT = "ebaw-soc-synth-1.0.0/"
POLICIES = {"AD", "CO", "RO", "GN", "EB", "ET"}


def audit(path):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError("Unexpected ZIP SHA-256")
    counts, columns = {}, {}
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        def table(name):
            with archive.open(ROOT + name + ".csv") as stream:
                reader = csv.DictReader(io.TextIOWrapper(stream, encoding="utf-8"))
                columns[name] = reader.fieldnames
                rows = list(reader)
                counts[name] = len(rows)
                return rows

        def index(name, field="proposal_id"):
            result = {row[field]: row for row in table(name)}
            if not all(result) or len(result) != counts[name]:
                raise ValueError(f"Missing or duplicate {field} in {name}")
            return result

        for name in ("observations", "ledger_anchors", "analyst_actions"):
            table(name)
        episodes = index("episodes", "episode_id")
        proposals = index("proposals")
        verdicts = index("gateway_verdicts")
        executions = index("executions")
        snapshots = defaultdict(set)
        for row in table("policy_snapshots"):
            snapshots[row["partition"], row["version"]].add(tuple(row.values()))

        outcomes = defaultdict(dict)
        for row in table("policy_outcomes"):
            joint = outcomes[row["proposal_id"]]
            if row["policy"] in joint:
                raise ValueError("Duplicate policy outcome")
            joint[row["policy"]] = row

    if not (proposals.keys() == verdicts.keys() == outcomes.keys()
            and executions.keys() <= proposals.keys()):
        raise ValueError("Unmatched proposal identifiers")
    paired = {field: Counter() for field in ("executed", "violation", "unsafe")}
    drift = Counter()
    test = {k for k, row in episodes.items() if row["split"] == "test"}
    for key, proposal in proposals.items():
        group = outcomes[key]
        if group.keys() != POLICIES or proposal["episode_id"] not in episodes:
            raise ValueError("Incomplete outcome set or missing episode")
        eb, gn = group["EB"], group["GN"]
        event = executions.get(key)
        if eb["executed"] != str(event is not None) or (event and any(
                eb[f] != event[f] for f in ("unsafe", "violation"))):
            raise ValueError("Execution disagrees with EB outcome")
        if proposal["episode_id"] not in test:
            continue
        for field in paired:
            paired[field][gn[field] + "_to_" + eb[field]] += 1
        if event is None:
            continue
        drift["executions"] += 1
        at = proposal["t_drift"]
        if not at or Decimal(at) >= Decimal(event["t_x"]):
            continue
        drift["before_execution"] += 1
        drift["before_execution_and_unsafe"] += int(event["unsafe"] == "True")
        check = verdicts[key]["t_reval"]
        timing = "no_recheck" if not check else (
            "before_recheck" if Decimal(at) < Decimal(check) else "at_or_after_recheck")
        drift[event["mode"] + "_" + timing] += 1

    return {
        "source": "Dmytro Prokopovych-Tkachenko, EBAW-SOC-Synth 1.0.0, CC BY 4.0",
        "doi": "https://doi.org/10.5281/zenodo.23246133",
        "synthetic": True,
        "sha256": SHA256,
        "rows": counts,
        "timing_and_link_fields": {
            name: sorted(f for f in fields if f.startswith("t_") or f.endswith("_id")
                         or f in {"partition", "version", "target_asset", "evidence_refs"})
            for name, fields in columns.items()
        },
        "policy_partition_version": {
            "distinct_keys": len(snapshots),
            "distinct_rows": sum(map(len, snapshots.values())),
            "keys_with_different_rows": sum(len(values) > 1 for values in snapshots.values()),
        },
        "test_episodes": len(test),
        "test_proposals": sum(paired["executed"].values()),
        "test_GN_to_EB": paired,
        "test_EB_ground_truth_drift": drift,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--print-only", action="store_true")
    args = parser.parse_args()
    result = audit(args.archive)
    if not args.print_only:
        expected = Path(__file__).with_name("ebaw130_result.json")
        if result != json.loads(expected.read_bytes()):
            raise SystemExit("Counts differ from ebaw130_result.json")
    print(json.dumps(result, indent=2, sort_keys=True))
