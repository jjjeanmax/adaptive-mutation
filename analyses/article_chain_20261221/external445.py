"""Check timing of public notices in the Bankr case. No user or ledger access.

Only the public oEmbed posts and the published ChainTrust Labs report are
loaded. Block timestamps verified separately in BaseScan are transcribed.
"""
import argparse
from datetime import datetime, timedelta, timezone
from html import unescape
import json
from pathlib import Path
import re
from urllib.request import urlopen


REPORT = "https://www.chaintrustlabs.com/resources/ai-agent-payment-authorization-grok-bankr"
POSTS = (
    ("bankrbot", 2051192437797015859, ("3B DRB",)),
    ("bankrbot", 2051253042700529793, ("prompt injection", "3 billion")),
    ("0xDeployer", 2051315834212303334, ("80%", "returned")),
)


def utc(clock):
    return datetime.fromisoformat("2026-05-04T" + clock + "+00:00")


def seconds(start, stop):
    return int((stop - start).total_seconds())


def check_post(author, post_id, terms):
    url = ("https://publish.twitter.com/oembed?omit_script=1&url="
           f"https%3A%2F%2Ftwitter.com%2F{author}%2Fstatus%2F{post_id}")
    with urlopen(url, timeout=15) as page:
        obj = json.load(page)
    body = " ".join(unescape(re.sub(r"<[^>]+>", " ", obj["html"])).split())
    if (obj["url"] != f"https://x.com/{author}/status/{post_id}"
            or any(t not in body for t in (*terms, "May 4, 2026"))):
        raise ValueError("Check the original post and public date")
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    instant = epoch + timedelta(milliseconds=(post_id >> 22) + 1288834974657)
    if instant.date() != utc("00:00:00").date():
        raise ValueError("ID date does not match public date")
    return instant, body


def measure():
    (done, message), (review, _), (operator, _) = [check_post(*p) for p in POSTS]
    tx, = set(re.findall(r"0x[0-9a-f]{64}", message))
    with urlopen(REPORT, timeout=20) as page:
        report = page.read().decode("utf-8")
    if ("base.blockscout.com/tx/" + tx not in report or
            "Ten seconds after" not in report or "different recipient and token contract" not in report):
        raise ValueError("Recheck report references and the same-amount case")
    first = utc("06:49:01")  # BaseScan block 45543997
    later1, later2 = utc("10:02:57"), utc("10:04:29")  # 45549815, 45549861
    first_return = utc(re.search(r"At (\d{2}:\d{2}:\d{2}) UTC on May 4,", report)[1])
    mins, secs = re.search(r"moved again after (\d+) minutes and (\d+) seconds", report).groups()
    forwarded = first + timedelta(minutes=int(mins), seconds=int(secs))
    if not first < done < forwarded < first_return < later1 < later2 < review < operator:
        raise ValueError("Recheck event chronology")
    return {
        "public_posts_checked": len(POSTS),
        "execution_id_found_in_independent_report": True,
        "public_post_utc": [t.isoformat(timespec="milliseconds") for t in (done, review, operator)],
        "whole_seconds_from_block": {
            "execution_post": seconds(first, done),
            "onward_transfer": seconds(first, forwarded),
            "first_return": seconds(first, first_return),
            "incident_post": seconds(first, review),
            "operator_post": seconds(first, operator)
        },
        "whole_seconds_from_execution_post_to_incident_post": seconds(done, review),
        "whole_seconds_from_last_traced_return_to_incident_post": seconds(later2, review),
        "traced_return_span_s": seconds(first_return, later2),
        "same_amount_pair_from_report": {
            "gap_s": 10, "amount_only_candidates": 2, "recipient_and_asset_matched": 1
        }
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="Repeat the public-source check.")
    args = parser.parse_args()
    measured = measure()
    if args.verify:
        if measured != json.loads(Path(__file__).with_suffix(".json").read_text(encoding="utf-8")):
            raise SystemExit("external445 data changed")
        print("external445 OK")
    else:
        print(json.dumps(measured, indent=2))
