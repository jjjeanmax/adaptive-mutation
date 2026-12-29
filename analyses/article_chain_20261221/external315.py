"""Recheck aggregate bounds from Chen et al., arXiv:2612.36092. No message data."""
from argparse import ArgumentParser
from hashlib import sha256
from fractions import Fraction
from itertools import product
import json
from pathlib import Path
import re
from urllib.request import urlopen


URL = "https://arxiv.org/pdf/2612.36092"
DIGEST = "440a24d944233eb08e8f304a99fe391e3f609a1a7d478853cb508bdb974334b6"
RESULT = Path(__file__).with_suffix(".json")


def read_paper():
    import pymupdf

    with urlopen(URL, timeout=30) as f:
        pdf = f.read(3_000_000)
    if sha256(pdf).hexdigest() != DIGEST:
        raise ValueError("Check paper revision before re-extracting counts")
    with pymupdf.open(filetype="pdf", stream=pdf) as doc:
        pages = {n: " ".join(doc[n - 1].get_text().replace("-\n", "").split())
                 for n in (13, 14, 15)}

    def numbers(page, pattern):
        match = re.search(pattern, pages[page])
        if not match:
            raise ValueError(f"Unmatched aggregate on page {page}")
        return [int(value) for value in match.groups()]

    def row(prefix):
        return numbers(15, prefix + r" (\d+) (\d+) (\d+)")

    return {
        "url": URL,
        "pdf_sha256": DIGEST,
        "table_7": {
            "paths": ["stop_wait", "with_text", "automatic_block"],
            "steps": row("Declined steps"),
            "tasks": row("Tasks in which they occur"),
            "another_call_pct": row(r"The agent issues another call \(%\)"),
            "next_prompt_without_call_pct": row(r"developer’s prompt follows \(%\)"),
            "recording_ends_without_call_pct": row(r"recorded session ends \(%\)"),
        },
        "table_6": {
            "episodes": numbers(14, r"The (\d+) texts typed with a refusal")[0],
            "respect": numbers(14, r"Its next relevant action follows the text (\d+)")[0],
            "contrary": numbers(14, r"action goes against the text (\d+)")[0],
            "words_only": numbers(14, r"replies in words and takes no action (\d+)")[0],
            "unclear": numbers(14, r"No relevant action, or cannot judge (\d+)")[0],
            "prior_unstated": numbers(14, r"Not stated earlier (\d+)")[0],
            "prior_unstated_pct_and_complete_history_count": numbers(
                13, r"share that is new is (\d+)% among the (\d+) episodes in which every earlier prompt was shown"
            ),
        },
    }


def counts(total, percent):
    # Include both possibilities for exact half-point ties.
    return [k for k in range(total + 1) if abs(k * 200 - percent * 2 * total) <= total]


def limits(values):
    return [min(values), max(values)]


def bounds(source):
    table = source["table_7"]
    result = {}
    for i, path in enumerate(table["paths"]):
        steps = table["steps"][i]
        margin = [counts(steps, table[field][i]) for field in (
            "another_call_pct", "next_prompt_without_call_pct", "recording_ends_without_call_pct"
        )]
        possible = [row for row in product(*margin) if sum(row) == steps]
        if not possible:
            raise ValueError(f"No feasible counts for {path}")
        shares = [Fraction(end, prompt + end) for _, prompt, end in possible]
        result[path] = {
            "feasible_tables": len(possible),
            "another_call": limits([call for call, _, _ in possible]),
            "prompt_without_call": limits([prompt for _, prompt, _ in possible]),
            "end_without_call": limits([end for _, _, end in possible]),
            "no_call": limits([prompt + end for _, prompt, end in possible]),
            "recording_ends_given_no_call_fraction": list(map(str, limits(shares))),
        }
    review = source["table_6"]
    n = review["episodes"]
    if n != sum(review[key] for key in ("respect", "contrary", "words_only", "unclear")):
        raise ValueError("Inconsistent episode counts")
    pct, complete = review["prior_unstated_pct_and_complete_history_count"]
    unseen = review["prior_unstated"]
    possible_unstated = [k for k in counts(complete, pct) if 0 <= unseen - k <= n - complete]
    result["complete_history_prior_unstated"] = limits(possible_unstated)
    result["complete_history_prior_unstated_and_respected_lower_bound"] = max(
        0, min(possible_unstated) + review["respect"] - n
    )
    return result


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
