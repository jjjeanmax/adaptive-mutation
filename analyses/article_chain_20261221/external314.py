"""Recheck aggregate bounds from Ho et al., USENIX Security 2017. No message data."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.request import urlopen


URL = "https://www.usenix.org/system/files/conference/usenixsecurity17/sec17-ho.pdf"
DIGEST = "babc6ca2c04b648bb8a1b9bc6300734a276d56331c08798aed0f23cfd31042af"
RESULT = Path(__file__).with_suffix(".json")


def read_paper():
    import pymupdf

    with urlopen(URL, timeout=30) as f:
        pdf = f.read(3_000_000)
    if sha256(pdf).hexdigest() != DIGEST:
        raise ValueError("Check paper revision before re-extracting counts")
    with pymupdf.open(filetype="pdf", stream=pdf) as doc:
        pages = {n: " ".join(doc[n - 1].get_text().replace("-\n", "").split())
                 for n in (12, 13, 14)}

    def numbers(page, pattern):
        match = re.search(pattern, pages[page])
        if not match:
            raise ValueError(f"Unmatched aggregate on page {page}")
        return [int(value) for value in match.groups()]

    def row(prefix):
        a, b, c, flagged, total = numbers(12, prefix + r" (\d+) (\d+) (\d+) (\d+) / (\d+)")
        if a + b + c != flagged or flagged > total:
            raise ValueError("Inconsistent totals")
        return [a, b, c, total - flagged]

    methods = {}
    for method in ("kNN", "GMM", "KDE", "DAS"):
        suffix = r" \(§ 5\.4\)" if method == "DAS" else ""
        hits, total, cap = numbers(14, method + suffix + r" (\d+)/(\d+) (\d+)")
        methods[method] = {"alerts_budget": cap, "flagged": hits, "campaigns": total}
    return {
        "url": URL,
        "pdf_sha256": DIGEST,
        "table_3_columns": ["alert_model_1", "alert_model_2", "alert_model_3", "no_alert"],
        "success_known": row(r"known \+ successful attack"),
        "success_new": row(r"unknown \+ successful attack"),
        "failed": row(r"failed attack"),
        "summary": row(r"Total Spearphish Detected"),
        "exercises_in_known": numbers(12, r"this includes (\d+) spearphishing exercise")[0],
        "staff_investigation_alerts": numbers(13, r"generated (\d+) alerts where the person who clicked")[0],
        "table_4": methods,
    }


def bounds(source):
    known, new, failed = (source[k] for k in ("success_known", "success_new", "failed"))
    if source["exercises_in_known"] != 1 or any(len(row) != 4 for row in (known, new, failed)):
        raise ValueError("Check published breakdown")
    totals = [sum(group) for group in zip(known, new, failed)]
    if totals != source["summary"] or sum(totals[:-1]) != source["table_4"]["DAS"]["flagged"]:
        raise ValueError("Check table 3 against table 4")
    comparisons = {}
    for name, row in source["table_4"].items():
        if row["campaigns"] != sum(totals) or row["alerts_budget"] != 10:
            raise ValueError("Check budget and denominator in table 4")
        comparisons[name] = [row["flagged"] - 1, row["flagged"]]
    cases = []
    # Remove the one exercise from each possible published cell in turn.
    for index, count in enumerate(known):
        if not count:
            continue
        success = [x + y - (j == index) for j, (x, y) in enumerate(zip(known, new))]
        yes = [sum(success[:-1]), sum(failed[:-1])]
        no = [success[-1], failed[-1]]
        cases.append({
            "exclude_from": source["table_3_columns"][index],
            "alert_goal_yes_no": yes,
            "no_alert_goal_yes_no": no,
            "successful_known_hits": sum(known[:-1]) - (index != 3),
            "correct_always_no": sum(failed),
            "correct_best_alert_only": max(yes) + max(no),
            "correct_best_three_columns_or_none": sum(max(a, b) for a, b in zip(success, failed)),
        })
    return {
        "campaigns": sum(totals) - 1,
        "successful": sum(known) + sum(new) - 1,
        "successful_known": sum(known) - 1,
        "failed": sum(failed),
        "flagged_min_max_by_method": comparisons,
        "cases": cases,
    }


def main():
    parser = ArgumentParser()
    parser.add_argument("--paper", action="store_true", help="check counts against the published PDF")
    parser.add_argument("--capture", action="store_true", help="create an initial aggregate record")
    args = parser.parse_args()
    saved = None if args.capture else json.loads(RESULT.read_text(encoding="utf-8"))
    data = read_paper() if args.paper or args.capture else saved["source"]
    current = {"source": data, "bounds": bounds(data)}
    if args.capture:
        with RESULT.open("x", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(current, indent=2) + "\n")
    elif current != saved:
        raise ValueError("Recalculation differs from archived aggregates")
    print(json.dumps(current["bounds"]))


if __name__ == "__main__":
    main()
