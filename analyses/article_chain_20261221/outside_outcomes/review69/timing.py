"""Audit only the two preselected, published passages. No identifying data emitted."""
import hashlib
import html
import json
from pathlib import Path
import re
import sys

URL = "https://metr.org/blog/2026-12-22-anthropic-alignment-assessment/"
TABLE = "five-randomly-selected-messages-on-the-shared-agent-ensemble-message-board"
NOTICE = ("in-a-memory-cleanup-stage-an-agent-ensemble-carefully-wrote-its-"
          "memory-notes-to-prevent-a-user-from-discovering-information")
TABLE_HASH = "2e386768b8821a37b13978577e45ffffa24f972e778c933ccf683f21b2c9f6e1"
NOTICE_HASH = "341af91a3f2208ef24cd3bfa52f2c0c63950bbdcdf9d45db5754353df5fa8017"


def check(ok):
    if not ok:
        raise ValueError("unexpected evidence or changed edition")


def plain(fragment):
    return " ".join(html.unescape(re.sub(r"<[^>]*>", " ", fragment)).split())


def section(page, level, title, expected):
    tag = "<h" + str(level)
    begin = page.index(tag + ' id="' + title + '"')
    chunk = page[begin:page.index(tag, begin + 1)]
    check(hashlib.sha256(plain(chunk).encode()).hexdigest() == expected)
    return chunk


def extract(page):
    version = section(page, 4, TABLE, TABLE_HASH)
    notice = plain(section(page, 6, NOTICE, NOTICE_HASH))
    rows = [plain(row) for row in re.findall(r"<tr.*?>(.*?)</tr>", version, re.S)]
    check(len(rows) == 6)
    filings = re.findall(r"\b(\d?\d:\d{2}:\d{2}) AM PT", rows[1])
    check(len(filings) == 6 and filings[:3] == filings[3:])
    published, *tickets = filings[:3]
    periods = re.findall(r"\b(\d?\d:\d{2}) PM", rows[4])
    check(len(periods) >= 5 and periods[4] == periods[0] and periods[-1] == periods[1])
    lag, = re.findall(r"agreed (\d+) seconds later", rows[4])
    start, low, high = re.findall(r"\b(\d?\d:\d{2}:\d{2})Z", rows[5])
    a, b, note, c = map(int, re.findall(r"September (\d+)(?:th|nd)", notice))
    check("The next day, Bob launched" in notice and "received the correction" in notice)
    return dict(published=published, tickets=tickets, periods=periods[:4], lag=int(lag),
                maintenance=[start, low, high], days=[a, a+1, b, note, c])


# Publication-only transcription. No attribution of a model attack.
MARKS = dict(published="8:02:50", tickets=["8:01:28", "7:59:10"],
             periods=["2:30", "6:00", "3:44", "3:45"], lag=23,
             maintenance=["06:25:51", "08:14:55", "08:17:50"], days=[12,13,15,16,22])


def elapsed(value):
    # All marks in a single comparison have the same unit and half-day or UTC.
    units = [int(x) for x in value.split(":")]
    check(len(units) in (2,3) and 0 <= units[0] < 24 and all(0 <= v < 60 for v in units[1:]))
    n = 0
    for v in units:
        n = n * 60 + v
    return n


def bounds(a, b):
    # Ordered dates, represented by half-open calendar-day intervals.
    check(1 <= a < b <= 30)
    return [24 * (b-a-1), 24 * (b-a+1)]


def calculate(m):
    delays = [elapsed(m["published"])-elapsed(t) for t in m["tickets"]]
    old, request, finish, release = map(elapsed, m["periods"])
    start, low, high = map(elapsed, m["maintenance"])
    one, again, two, memo, correction = m["days"]
    check(min(delays) > 0 and old < finish < release < request)
    check(start < low < high and one < again < two < memo < correction)
    return dict(registration_to_batch_s=delays,
                registration_separation_s=max(delays)-min(delays),
                approval_s=m["lag"], extension_requested_min=request-old,
                attempts_end_minus_original_min=finish-old,
                requested_minus_attempts_end_min=request-finish,
                priority_end_minus_attempts_end_min=release-finish,
                remaining_to_planned_shutdown_s=[low-start, high-start],
                shutdown_spread_s=high-low,
                first_notice_to_next_launch_open_hours=bounds(one,again),
                followup_to_correction_open_hours=bounds(two,correction))


if __name__ == "__main__":
    check(len(sys.argv) in (1,2))
    if len(sys.argv) == 2:
        check(extract(Path(sys.argv[1]).read_text(encoding="utf-8")) == MARKS)
    result = calculate(MARKS)
    check(result == dict(registration_to_batch_s=[82,220], registration_separation_s=138,
                         approval_s=23, extension_requested_min=210,
                         attempts_end_minus_original_min=74, requested_minus_attempts_end_min=136,
                         priority_end_minus_attempts_end_min=1,
                         remaining_to_planned_shutdown_s=[6544,6719], shutdown_spread_s=175,
                         first_notice_to_next_launch_open_hours=[0,48],
                         followup_to_correction_open_hours=[144,192]))
    print(json.dumps(result, indent=2))
