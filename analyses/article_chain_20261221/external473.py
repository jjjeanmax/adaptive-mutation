"""Verify an incident-level timeline from Alpic AI. Retain no individual log entries."""
import argparse
from datetime import date
from hashlib import sha256
from html import unescape
import json
import re
from urllib.request import Request, urlopen


URL = "https://alpic.ai/blog/security-incident-report-december-2026"
DAY = date(2026, 12, 23)
PIN = "42a65da15e6489a3e6a69265b16076896c08e904eb77ce365617428f7953a9c7"
STAMP = re.compile(r"^(\d\d:\d\d)(?:[-–](\d\d(?::\d\d)?))?(?=\s|$)")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def clean(fragment):
    return " ".join(unescape(re.sub(r"<[^>]+>", "", fragment)).split())


def minute(clock):
    h, m = map(int, clock.split(":"))
    require(0 <= h < 24 and 0 <= m < 60, "clock")
    return h * 60 + m


def span(text):
    match = STAMP.match(text)
    require(match is not None, "missing leading time")
    start, stop = match.groups()
    if stop and ":" not in stop:
        stop = start[:3] + stop
    bounds = minute(start), minute(stop or start)
    require(bounds[0] <= bounds[1], "reversed interval")
    return bounds


def read_report():
    request = Request(URL, headers={"User-Agent": "Mozilla/5.0 (compatible; academic timeline check)"})
    with urlopen(request, timeout=30) as reply:
        require(reply.status == 200 and reply.geturl() == URL and
                reply.headers.get_content_type() == "text/html", "report unavailable")
        page = reply.read().decode("utf-8")
    require(f'<link rel="canonical" href="{URL}"' in page, "canonical URL")
    day = f"December {DAY.day}, {DAY.year}"
    titles = re.findall(r"<h1\b[^>]*>(.*?)</h1>", page, re.S)
    require(len(titles) == 1 and day in clean(titles[0]), "report date")
    blocks = re.findall(r"<h3\b[^>]*>Timeline</h3>(.*?)(?=<h[23]\b)", page, re.S)
    require(len(blocks) == 1, "timeline section")
    section = blocks[0]
    dates = re.findall(r"<h4\b[^>]*>(.*?)</h4>", section, re.S)
    require(len(dates) == 1 and clean(dates[0]) == day and
            "UTC" in clean(section.partition("<h4")[0]), "timeline date or timezone")
    items = re.findall(r"<li\b[^>]*>(.*?)</li>", section, re.S)
    rows = [("<h6" in s, clean(s)) for s in items]
    encoded = json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode()
    require(sha256(encoded).hexdigest() == PIN, "timeline changed, review before use")
    require(len(rows) == 17 and sum(flag for flag, _ in rows) == 7, "schema")
    intervals = [span(text) for _, text in rows]
    require(intervals == sorted(intervals) and sum(a < b for a, b in intervals) == 4,
            "order or count of intervals")
    # These are the only fields needed from the incident description outside the timeline.
    paragraphs = [clean(p) for p in re.findall(r"<p\b[^>]*>(.*?)</p>", page, re.S)]
    summary = [p for p in paragraphs if "began containment" in p]
    require(len(summary) == 1 and any("nine additional" in p and "could not determine" in p
                                      for p in paragraphs), "scope of findings")
    times = re.findall(r"(\d\d:\d\d) UTC", summary[0])
    require(len(times) == 3, "summary times")
    require(list(map(minute, times)) == [intervals[i][1] for i in (0, 5, 15)],
            "summary differs from timeline")
    # Positions below refer to the digest-pinned timeline in its original order.
    for i, marker in [(3, "GuardDuty"), (5, "stopped"), (14, "blocked"),
                      (15, "last unauthorized access"), (16, "began notifying")]:
        require(marker in rows[i][1] and rows[i][0] == (i != 15), "landmark")
    return intervals[0], intervals[3], intervals[5], intervals[14], intervals[15], intervals[16]


def compare(fields):
    start, alert, action, block, last, notice = fields
    require(all(x[0] == x[1] for x in (alert, action, block, notice)), "point times")
    require(start[0] < start[1] < alert[0] < action[0] < block[0] < last[0] < last[1] < notice[0],
            "landmark order")
    minutes = {
        "start_to_alert": [alert[0] - x for x in reversed(start)],
        "alert_to_first_response": action[0] - alert[0],
        "alert_to_last_interval": [x - alert[0] for x in last],
        "first_response_to_last_interval": [x - action[0] for x in last],
        "later_block_to_last_interval": [x - block[0] for x in last],
        "last_end_to_notice": notice[0] - last[1],
    }
    require(list(minutes.values()) == [[98, 106], 15, [104, 108], [89, 93], [3, 7], 35],
            "minute differences")
    return minutes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify", action="store_true", help="read the public report and verify")
    mode.add_argument("--offline", action="store_true", help="arithmetic only, no source check")
    args = parser.parse_args()
    require(span("01:04-07") == span("01:04–01:07") == (64, 67), "short range")
    require(span("01:04 note 02:05") == (64, 64), "ignore clocks within commentary")
    static = tuple(map(span, ("17:14–17:22", "19:00", "19:15", "20:41", "20:44–20:48", "21:23")))
    fields = read_report() if args.verify else static
    require(fields == static, "reference times")
    print(json.dumps(dict(date=DAY.isoformat(), source_checked=args.verify, minutes=compare(fields)),
                     sort_keys=True))


if __name__ == "__main__":
    main()
