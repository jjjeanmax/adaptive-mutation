"""Reproduce aggregate calculations without retaining any subject or object IDs."""
import argparse
from collections import Counter
import csv
from datetime import datetime, time
from hashlib import sha256
import io
import json
from pathlib import Path
import re
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
GTS = "https://bugzilla.mozilla.org/attachment.cgi?id=9690000"
REPORT = "https://bugzilla.mozilla.org/rest/bug/2091860/comment?include_fields=id,text,creation_time,count"
CSV_HASH = "691832215dc1d69870f317862c399c188f7cb4bd4896637b663a705ba437e227"
TEXT_HASH = "35b60fe71384faefaa62700c937ef2c971a45c48bcafa9cd3735a08107f09bee"


def check(condition, message):
    if not condition:
        raise ValueError(message)


def read_public(url):
    with urlopen(url, timeout=30) as f:
        data = f.read(2_000_001)
    check(len(data) <= 2_000_000, "Unexpected source size")
    return data


def gts_source():
    reports = json.loads(read_public(REPORT))["bugs"]["2091860"]["comments"]
    text, = [c["text"] for c in reports if c["count"] == 2]
    check(sha256(text.encode()).hexdigest() == TEXT_HASH, "Report changed, review before use")
    check("All times are UTC." in text, "Check time basis")

    def milestone(key):
        stamp, = re.findall(r"^- (\d{4}-\d\d-\d\d \d\d:\d\d): [^\n]*" + key, text, re.M)
        return stamp.replace(" ", "T") + "Z"

    body = read_public(GTS)
    check(sha256(body).hexdigest() == CSV_HASH, "Attachment has changed")
    rows = list(csv.DictReader(io.StringIO(body.decode("utf-8-sig"))))
    key = "Certificate SHA-256 hash"
    check(len({r[key] for r in rows if r[key]}) == len(rows), "Object count is ambiguous")
    revoked = [r["Revocation date"] for r in rows]
    parse = datetime.fromisoformat
    for r in rows:
        check(r["Is revoked?"] == "Yes", "Review revocation status")
        for field in ("Not before", "Not after", "Revocation date"):
            check(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ",
                               r[field]), "Review timestamp format")
        check(parse(r["Not before"]) < parse(r["Revocation date"]) < parse(r["Not after"]),
              "Revocation outside original validity interval")
    events = {
        "scope_set": milestone("finalizes the revocation scope at 818"),
        "completed_report": milestone("completes revocation of all 818"),
        "separate_deactivation_37": milestone("administrative deactivation of 37"),
        "unique_revoked_within_validity": len(rows),
        "earliest_expiration": min(r["Not after"] for r in rows),
        "distinct_revocation_seconds": len(set(revoked)),
        "first": min(revoked),
        "last": max(revoked),
        "by_minute_utc": dict(Counter(s[:16] + "Z" for s in revoked)),
    }
    # Also validate every minute-based calculation against the original seconds.
    times = list(map(parse, revoked))
    for hm, counts in gts_counts(events)["prior_with_assumed_delay_minutes"].items():
        cutoff = parse("2026-11-10T" + hm + "Z")
        for delay, count in counts.items():
            check(count == sum((cutoff - t).total_seconds() > int(delay)*60 for t in times),
                  "Aggregation changed cutoff counts")
    return events


def gts_counts(events):
    parse = datetime.fromisoformat
    minutes = {parse(k): n for k, n in events["by_minute_utc"].items()}
    n = events["unique_revoked_within_validity"]
    check(sum(minutes.values()) == n == 818, "Invalid total")
    first, last = parse(events["first"]), parse(events["last"])
    check(first.replace(second=0) == min(minutes) and last.replace(second=0) == max(minutes),
          "Invalid minute range")
    check(parse(events["scope_set"]) < first <= last < parse(events["completed_report"])
          < parse(events["separate_deactivation_37"]) < parse(events["earliest_expiration"]),
          "Invalid milestone sequence")
    # Whole-minute cutoffs, strict inequality. No per-object timestamps required.
    samples = {}
    for minute in ("21:50", "21:55", "22:00"):
        cutoff = parse("2026-11-10T" + minute + "Z")
        samples[minute] = {
            str(delay): sum(k for t, k in minutes.items() if (cutoff - t).total_seconds() > 60*delay)
            for delay in (0, 1, 5, 15)
        }
    return dict(span_seconds=int((last-first).total_seconds()), prior_with_assumed_delay_minutes=samples)


def fca_counts(events):
    # Numeric facts transcribed from FCA §§4.35–4.44, pages 17–19.
    n, suspended, filled = (events[k] for k in ("admitted", "suspended", "partially_filled"))
    check(events["submitted"] - events["blocked"] == events["forwarded"], "Submission count")
    check(events["forwarded"] - events["rejected"] == n, "Admission count")
    check(events["alerts"] == n and suspended + events["unsuspended"] == n and
          0 <= suspended <= n and 0 <= filled <= n, "Outcome count")
    first, last, cancel = (time.fromisoformat(events[k]) for k in ("alert_window_start", "alert_window_end", "cancel"))
    check(first <= last < cancel < time.fromisoformat(events["escalation_minute"]),
          "Alert interval")
    check(0 <= events["retained_by_secondary_monitor"] <= events["alerts"], "Filter count")
    def seconds(t):
        return t.hour * 3600 + t.minute * 60 + t.second
    # Without a cross-tab, enumerate every nonnegative integer completion.
    possible = [i for i in range(suspended + 1) if 0 <= filled-i <= n-suspended]
    return dict(alert_window_seconds=seconds(last)-seconds(first),
                filtered_out=events["alerts"] - events["retained_by_secondary_monitor"],
                alert_window_start_to_cancel_seconds=seconds(cancel)-seconds(first),
                suspended_with_partial_fill=[min(possible), max(possible)],
                suspended_without_reported_partial_fill=[suspended-max(possible), suspended-min(possible)])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="store_true", help="also read public GTS report and CSV in memory")
    args = parser.parse_args()
    saved = json.loads((HERE / "aggregate.json").read_bytes())
    if args.source:
        check(gts_source() == saved["gts_utc"], "GTS source differs from the fixed summary")
    check(gts_counts(saved["gts_utc"]) == saved["gts_calculated"], "GTS calculation differs")
    check(fca_counts(saved["fca_report_clock"]) == saved["fca_calculated"], "FCA calculation differs")
    print("GTS report and CSV verified." if args.source else "Offline aggregates only.")
    print("GTS timing and FCA count bounds verified. FCA inputs require manual comparison with the PDF.")


if __name__ == "__main__":
    main()
