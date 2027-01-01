"""Recalculate the interval and ordering controls from two public incident reports.

--check-sources compares recorded times with the publishers' public articles.
No API calls to the affected systems or log downloads are needed.
"""
import argparse
from datetime import datetime
import html
import json
from pathlib import Path
import re
from urllib.request import urlopen


INCIDENT = "https://posthog.com/blog/posthog-attack-dec-2026"
CAMPAIGN = "https://www.obsidiansecurity.com/blog/icarus-klue-salesforce-integration-supply-chain-attack"
OUTPUT = Path(__file__).with_suffix(".json")
SNAPSHOT = {
    "posthog_url": INCIDENT,
    "utc_2026_12_07": {"read": ["15:20", "19:30"], "access": ["17:30", "23:50"]},
    "utc_2026_12_08": {
        "last_signed_in_success": "05:56",
        "sign_out": "15:28",
        "reported_failed_attempts": ["15:31", "15:41"],
        "network_block": "16:10",
        "us_app_revocation": "16:35",
    },
    "obsidian_url": CAMPAIGN,
    "klue_in_report_order": ["immediate", "approx 30 min", "approx 6.5 h", "immediate"],
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def minute(hm):
    time = datetime.strptime(hm, "%H:%M")
    return 60 * time.hour + time.minute


def calculate(s):
    first = s["utc_2026_12_07"]
    a, b = map(minute, first["read"])
    c, d = map(minute, first["access"])
    require(a < b and c < d, "Invalid window on December 7")
    common = max(0, min(b, d) - max(a, c))
    second = s["utc_2026_12_08"]
    u, v = map(minute, second["reported_failed_attempts"])
    last = minute(second["last_signed_in_success"])
    end = minute(second["sign_out"])
    block = minute(second["network_block"])
    revoke = minute(second["us_app_revocation"])
    require(last < end < u <= v < block < revoke, "Check event order on December 8")
    gaps = []
    for gap in s["klue_in_report_order"]:
        if gap == "immediate":
            gaps.append(None)
            continue
        _, amount, unit = gap.split()
        gaps.append(float(amount) * {"min": 1, "h": 60}[unit])
    return {
        "posthog_dec07_minutes": {
            "read_window": b - a, "access_window": d - c,
            "overlap": common, "union": b - a + d - c - common,
        },
        "posthog_dec08_minutes": {
            "last_success_to_signout": end - last,
            "first_last_failures_after_signout": [u - end, v - end],
            "last_failure_to_network_block": block - v,
            "last_failure_to_us_app_revocation": revoke - v,
        },
        "klue_approx_minutes_null_if_unquantified": gaps,
        "klue_unquantified": gaps.count(None),
    }


def article(url):
    with urlopen(url, timeout=20) as page:
        require(page.geturl() == url, "Check the article URL")
        body = page.read(4 * 1024 * 1024).decode("utf8", errors="replace")
    body = re.sub(r"<script[^>]*>.*?</script>", " ", body, flags=re.S | re.I)
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", body)).split())


def check_sources(s):
    page = article(INCIDENT)
    day = s["utc_2026_12_07"]
    event = s["utc_2026_12_08"]
    anchors = [
        "December 7, " + " to ".join(day["read"]),
        "December 7, " + " to ".join(day["access"]),
        "December 8, " + event["last_signed_in_success"],
        "last successful signed-in",
        "Signed everyone out",
        "at " + event["sign_out"],
        "From " + " to ".join(event["reported_failed_attempts"]),
        "All attempts failed",
        "Blocked the network",
        "at " + event["network_block"],
        "Revoked all connected",
        "at " + event["us_app_revocation"],
    ]
    pos = 0
    for anchor in anchors:
        pos = page.index(anchor, pos) + len(anchor)
    page = article(CAMPAIGN)
    pos = 0
    for org, gap in zip(("first", "Another", "third", "fourth"), s["klue_in_report_order"], strict=True):
        pos = page.index(org + " impacted organization", pos)
        sentence = page[pos:pos + 560].split(" impacted organization")[1]
        if gap == "immediate":
            anchor = "exfiltration immediately"
        else:
            _, amount, unit = gap.split()
            anchor = "approximately " + amount + {"min": " minutes", "h": " hours"}[unit]
        require(anchor in sentence, "Check reported delay for " + org)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-sources", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.check_sources:
        check_sources(SNAPSHOT)
        print("Verified public timing anchors in both articles.")
    result = {"reported": SNAPSHOT, "derived": calculate(SNAPSHOT)}
    if args.write:
        with OUTPUT.open("x", encoding="utf8") as file:
            json.dump(result, file, indent=2)
            file.write("\n")
    elif args.verify:
        require(json.loads(OUTPUT.read_text(encoding="utf8")) == result, "Result differs")
        print("Timing calculations match external440.json.")
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
