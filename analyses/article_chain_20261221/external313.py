"""Recheck aggregate bounds from Ho et al., USENIX Security 2019. No message data."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.request import urlopen


URL = "https://www.usenix.org/system/files/sec19-ho.pdf"
DIGEST = "e6c0b5df7370d1340d98fcecfc2d48d0e1273175ff11b9047df3dec3c457f804"
RESULT = Path(__file__).with_suffix(".json")


def read_paper():
    import pymupdf

    with urlopen(URL, timeout=30) as f:
        pdf = f.read(3_000_000)
    if sha256(pdf).hexdigest() != DIGEST:
        raise ValueError("Check paper revision before re-extracting counts")
    with pymupdf.open(filetype="pdf", stream=pdf) as doc:
        pages = {n: " ".join(doc[n - 1].get_text().replace("-\n", "").split())
                 for n in (8, 9, 15)}

    def numbers(page, pattern):
        match = re.search(pattern, pages[page])
        if not match:
            raise ValueError(f"Unmatched aggregate on page {page}")
        return [int(value) for value in match.groups()]

    total, accounts, orgs = numbers(9, r"# incidents (\d+) # ATOs (\d+) # organizations w/ 1\+ incident (\d+)")
    n, inactive, days = numbers(15, r"Out of the (\d+) incidents, (\d+) incidents were sent by an .inactive. \(quiescent\) ATO that sent zero emails across all (\d+) days")
    active, outside = numbers(15, r"Of the remaining (\d+) incidents sent by an active ATO, (\d+) incidents fall completely outside")
    if n != total or "all but three lateral phishing incidents occurred during a work day" not in pages[15]:
        raise ValueError("Inconsistent totals or weekend count")
    return {
        "url": URL,
        "pdf_sha256": DIGEST,
        "train_test": {
            "detected_also_user_reported": numbers(8, r"Detected Known Attacks (\d+) (\d+)"),
            "detected_without_report": numbers(8, r"Detected New Attacks (\d+) (\d+)"),
            "missed": numbers(8, r"Missed Attacks \(FN\) (\d+) (\d+)"),
        },
        "organizations_affected": orgs,
        "accounts": accounts,
        "incidents": total,
        "history_days": days,
        "inactive": inactive,
        "active": active,
        "outside_hours": outside,
        "weekend": 3,
    }


def bounds(source):
    total = source["incidents"]
    counts = source["train_test"]
    inactive, active = source["inactive"], source["active"]
    outside, weekend = source["outside_hours"], source["weekend"]
    if sum(map(sum, counts.values())) != total or inactive + active != total or not 0 <= outside <= active:
        raise ValueError("Counts disagree")
    # Distribute weekend incidents over the three disjoint groups.
    flagged = [inactive + outside + w3
               for w1 in range(min(weekend, inactive) + 1)
               for w2 in range(min(weekend - w1, outside) + 1)
               if 0 <= (w3 := weekend - w1 - w2) <= active - outside]
    low, high = min(flagged), max(flagged)

    def unflagged(n):
        return {"incidents": n, "min": max(0, n - high), "max": min(n, total - low)}

    reported = counts["detected_also_user_reported"]
    return {
        "inside_hour_range_among_active": active - outside,
        "weekend_allocations": len(flagged),
        "flagged_min_max": [low, high],
        "unflagged": {
            "all": unflagged(total),
            "test_period": unflagged(sum(pair[1] for pair in counts.values())),
            "detected_also_user_reported": unflagged(sum(reported)),
            "test_detected_also_user_reported": unflagged(reported[1]),
        },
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
