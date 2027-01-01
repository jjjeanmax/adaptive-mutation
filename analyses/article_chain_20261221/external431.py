"""Recalculate bounds on prior evidence from Kao & Pi, Systems 14(11), 1386.

https://doi.org/10.3390/systems14111386 (CC BY 4.0).
Only published aggregates, no SOC event rows. --online checks the article in RAM.
"""
import argparse
from fractions import Fraction
import html
import json
from pathlib import Path
import re
from urllib.request import Request, urlopen


URL = "https://www.mdpi.com/2079-8954/14/11/1386"
# Table 2, order as printed. Each pair is matched prior notices / restart alerts
# counted at the alert level, not the number of unique announcements.
COMPONENTS = {
    "A_web": (49, 53), "A_db": (14, 16), "B_web": (18, 19), "B_db": (17, 18),
    "C_web": (16, 16), "C_db": (18, 18), "D_web": (17, 17), "D_db": (11, 12),
    "E_web": (12, 15), "E_db": (8, 10), "F": (7, 11), "identity": (18, 19),
}
# Section 3.3. Service and component only. These are not verified assignments.
LOOKBACK = {1: 197, 3: 205, 7: 206, 10: 206, 14: 206}
MULTIPLE = 27
EPISODES = (178, 196)


def require(condition, label):
    if not condition:
        raise ValueError(label)


def check_source():
    request = Request(URL, headers={"User-Agent": "Lab02-public-bulletin-audit"})
    with urlopen(request, timeout=20) as f:
        page = f.read(2_000_001)
    require(len(page) <= 2_000_000, "unexpected size")
    txt = " ".join(html.unescape(re.sub(r"<[^>]*>", " ", page.decode("utf-8"))).split())
    block = re.search(r"Platform A \(web\) (.{1,1200}?) Total 205 224 91\.5", txt)
    require(block is not None, "table 2 missing")
    rows = re.findall(r"(Platform [A-F](?: \((?:web|database)\))?|Identity service)"
                      r" (\d+) (\d+) (\d+\.\d+)", block.group(0))
    require(len(rows) == len(COMPONENTS), "component count")
    for (name, a, n, pct), (label, pair) in zip(rows, COMPONENTS.items()):
        key = (name.removeprefix("Platform ").replace(" (web)", "_web")
               .replace(" (database)", "_db").replace("Identity service", "identity"))
        require(key == label and (int(a), int(n)) == pair, "table 2 row")
        # Compare with the table's one-decimal percentages.
        require(abs(Fraction(100 * int(a), int(n)) - Fraction(pct)) <= Fraction(1, 20),
                "table 2 percentage")
    # Appendix A, table A1. Check monthly and total margins, not individual labels.
    months = re.search(r"Month C1 C2 C3 C4 C5 C6 C7 C8 C9 Total (.+?) Total 205 157", txt)
    require(months is not None, "table A1")
    rows = re.findall(r"[A-Za-z]{3} 202[56] ((?:\d+ ){9}\d+)", months.group(1))
    counts = [list(map(int, row.split())) for row in rows]
    require(len(counts) == 17 and all(sum(row[:-1]) == row[-1] for row in counts),
            "table A1 rows")
    require(list(map(sum, zip(*counts))) == [205, 157, 23, 9, 7, 9, 10, 1, 2, 423],
            "table A1 margins")
    for marker in (
        "196 maintenance episodes, of which 178 had been announced",
        "197, 205, 206, 206 and 206 announced alerts respectively",
        "Twenty-seven alerts had more than one candidate announcement within ten days",
        "scheduled-time condition resolved each to a single announcement",
        "96.1 per cent fell within 24 h",
        "nineteen restart alerts were verified with the responsible system owner",
        "each case the restart proved to be planned maintenance",
        "Component condition added 423 224 206 18",
        "423 224 205 19",
    ):
        require(marker in txt, "review section 3.3 or appendix C")


def limits(matched, n):
    """Best possible coverage with these matches alone, if all arrive in time."""
    require(0 <= matched <= n and n > 0, "invalid count")
    minimum = (4 * n + 4) // 5
    maximum = n // 20
    return dict(total=n, matched=matched, unmatched=n-matched,
                coverage_ceiling_pct=round(100*matched/n, 2),
                false_exclusion_floor_if_unmatched_rejected_pct=round(100*(n-matched)/n, 2),
                required_80=minimum, allowed_5=maximum,
                margin_for_missing_matched_alerts=matched-minimum,
                hold_open_or_explain_to_meet_5=max(0, n-matched-maximum))


def calculate():
    matched, n = map(sum, zip(*COMPONENTS.values()))
    require((matched, n) == (205, 224), "table 2 totals")
    groups = {k: limits(a, size) for k, (a, size) in COMPONENTS.items()}
    # Invert the published percentage rounded to one decimal place.
    near = [a for a in range(matched+1)
            if Fraction(9605, 100) <= Fraction(100*a, matched) < Fraction(9615, 100)]
    require(near == [LOOKBACK[1]], "24 h margin")
    possible = LOOKBACK[10] - MULTIPLE
    # Under the paper's account, the time condition resolves all 27 ambiguities.
    clean = matched - MULTIPLE
    require(0 <= clean <= possible <= n, "candidate partition")
    return dict(
        all_alerts=423,
        restart_alerts=limits(matched, n),
        restart_episodes=limits(*EPISODES),
        service_component_candidates_by_days={str(d): k for d, k in LOOKBACK.items()},
        ten_days=dict(ambiguous=MULTIPLE, no_candidate=n-LOOKBACK[10],
                      unique_candidates=possible,
                      unique_candidate_ceiling_pct=round(100*possible/n, 2),
                      supported_without_resolving_ambiguity=clean,
                      supported_without_resolving_ambiguity_pct=round(100*clean/n, 2)),
        within_24h=limits(near[0], n),
        component_count=len(groups),
        components_at_least_80=sum(5*a >= 4*k for a, k in COMPONENTS.values()),
        components_at_most_5_unmatched=sum(20*(k-a) <= k for a, k in COMPONENTS.values()),
        components=groups,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--online", action="store_true")
    if parser.parse_args().online:
        check_source()
    result = calculate()
    path = Path(__file__).with_suffix(".json")
    if path.exists():
        require(json.loads(path.read_text(encoding="utf-8")) == result, "aggregate mismatch")
    print(json.dumps(result, sort_keys=True, indent=2))
