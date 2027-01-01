"""Recompute intervals from public incident write-ups, with optional live checks.

Only text from the three reports is inspected. Do not fetch any linked
samples, customer URLs or executable content. All times are nominal UTC.
"""
from datetime import datetime, timedelta
from html import unescape
import json
from pathlib import Path
import re
import sys
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
OUT = HERE / "external438.json"
BREVO = "https://status.brevo.com/incidents/01M2QBC4EZ24ZACW6SWQYVW8N3/write-up"
SANSEC = "https://sansec.io/research/brevo-supply-chain-attack"
OHEY = "https://ohey.ca/research/polymarket-debugbear-wallet-drainer/"
# Selected factual timestamps transcribed from the reports. Binary values
# describe a fetched representation only, never the requester's phase.
SITE, EMBED, STOP, CHECK = "15:01", "16:07", "20:30", "20:42"
CLEAN, FIRST = "16:04:23", "16:05:18"
LATER = ("16:10:27", "18:23:11", "19:56:00")
CACHED_NEXT_DAY = "17:45"
BUILD, ALERT = "17:59:20", "18:00:58"
# Estimated prior origin time reported by Ohey, collection time, age in seconds.
SAMPLES = (("11:48:50", "12:06:55", 1085), ("17:27:45", "18:12:06", 2661))


def need(condition):
    if not condition:
        raise ValueError("Check timestamps, source revision or published aggregates")


def check_sources():
    checks = {
        BREVO: (
            "14 September 2026",
            f"{SITE} Worker routed to all", f"{EMBED} Worker updated",
            f"{STOP} Malicious Worker and its routes removed",
            f"{CHECK} Independent verification",
        ),
        SANSEC: (
            f"2026-09-14 {CLEAN} Last clean sdk-loader.js observed",
            f"2026-09-14 {FIRST} First malicious sdk-loader.js observed",
            f"2026-09-15 {CACHED_NEXT_DAY} Last CSP report from a cached copy",
            "Verified copies: sdk-loader.js",
        ),
        OHEY: (
            f"2026-10-29 {BUILD} Polymarket builds production",
            f"2026-10-29 {ALERT} DebugBear posts",
        ),
    }
    for url, excerpts in checks.items():
        with urlopen(url, timeout=20) as response:
            need(response.geturl() == url)
            raw = response.read(2_000_001)
        need(len(raw) <= 2_000_000)
        page = " ".join(unescape(re.sub(r"<[^>]+>", " ", raw.decode())).split())
        for part in excerpts:
            need(part in page)
        if url == SANSEC:
            body = page.split(excerpts[-1], 1)[1].split("brevo-conversations.js", 1)[0]
            need(sorted(re.findall(r"\d\d:\d\d:\d\d", body)) == list(LATER))
        if url == OHEY:
            for stamp, capture, age in SAMPLES:
                line = page.split("2026-10-29 " + stamp, 1)[1].split("2026-10-29", 1)[0]
                need(f"at {capture}, {age:,} seconds old" in line)


def compare():
    def t(s):
        return datetime.fromisoformat("2026-09-14T" + s)

    def dt(a, b):
        return int((a-b).total_seconds())

    events = [(t(CLEAN), False)] + [(t(s), True) for s in (FIRST, *LATER)]
    need(all(a[0] < b[0] for a, b in zip(events, events[1:])))
    need(t(SITE) < t(CLEAN) < t(FIRST) < t(EMBED) < t(LATER[0]) < t(LATER[-1]) < t(STOP))

    def classify(start):
        counts = dict(TP=0, TN=0, FP=0, FN=0)
        for when, changed in events:
            flag = t(start) <= when < t(STOP)
            counts[("T" if flag == changed else "F") + ("P" if flag else "N")] += 1
        return counts

    # A hypothetical *single* switch at T would require clean < T <= first.
    # This is not a bound on the actual time of an infrastructure change.
    site, embed = classify(SITE), classify(EMBED)
    need(site == dict(TP=4,TN=0,FP=1,FN=0))
    need(embed == dict(TP=3,TN=1,FP=0,FN=1))
    cached = t(CACHED_NEXT_DAY) + timedelta(days=1)
    one = dict(
        representations=len(events), global_window=site, embedded_window=embed,
        interval_seconds=dt(t(FIRST), t(CLEAN)),
        single_switch_offset_from_embedded_start_seconds={
            "lower_exclusive": dt(t(CLEAN), t(EMBED)),
            "upper_inclusive": dt(t(FIRST), t(EMBED)),
        },
        cache_report_after_removal_minutes=dt(cached, t(STOP))//60,
        cache_report_after_verification_minutes=dt(cached, t(CHECK))//60,
    )

    def oct_time(s):
        return datetime.fromisoformat("2026-10-29T" + s)

    for before, after, age in SAMPLES:
        need(dt(oct_time(after), oct_time(before)) == age)
    old, seen, _ = SAMPLES[1]
    need(oct_time(old) < oct_time(BUILD) < oct_time(ALERT) < oct_time(seen))
    two = dict(
        age_consistency_checks=len(SAMPLES),
        build_after_estimated_prior_time_seconds=dt(oct_time(BUILD), oct_time(old)),
        capture_after_build_seconds=dt(oct_time(seen), oct_time(BUILD)),
        capture_after_public_alert_seconds=dt(oct_time(seen), oct_time(ALERT)),
    )
    need(two["capture_after_build_seconds"]
         + two["build_after_estimated_prior_time_seconds"] == SAMPLES[1][2])
    return {"brevo": one, "debugbear": two}


if __name__ == "__main__":
    need(sys.argv[1:] in (["--write"],["--verify"],["--check-sources"]))
    if sys.argv[1] == "--check-sources":
        check_sources()
    data = compare()
    if sys.argv[1] == "--write":
        with OUT.open("x", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(data, sort_keys=True, indent=2) + "\n")
    need(data == json.loads(OUT.read_bytes()))
    print(data)
