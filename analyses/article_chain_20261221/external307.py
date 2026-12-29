"""Recompute the time bounds of the 2025 Case incident from public metadata only."""
import argparse
from datetime import datetime, date, timezone
import json
from pathlib import Path
from urllib.request import urlopen


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def parse(text):
    return datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)


def seconds(later, earlier):
    return int((later - earlier).total_seconds())


def within(delta, horizon):
    # Both original times are in a common one-second binning convention.
    # This evaluates only the retrospective separation, not a decision SLA.
    if delta + 1 <= horizon:
        return "yes"
    if delta - 1 > horizon:
        return "no"
    return "undetermined"


def compute(data):
    first, last = map(date.fromisoformat, data["campaign_dates_inclusive"])
    times = []
    counts = []
    since_login = []
    intervals = []
    login = None
    for stamp, kind in data["rows_utc"]:
        pair = stamp.replace(" and ", " to ").split(" to ")
        start = parse(pair[0])
        end = parse(stamp[:11] + pair[1]) if len(pair) == 2 else start
        require(len(pair) <= 2 and start <= end, "invalid row")
        require(first <= start.date() <= end.date() <= last, "outside vendor dates")
        require(not times or start > times[-1], "unordered times")
        times.append(end)
        if kind == "login":
            login = start
        if kind == "case_count":
            require(login is not None, "missing earlier login")
            counts.append(start)
            since_login.append(seconds(start, login))
        if kind == "case_bulk_interval":
            require(" to " in stamp and end > start, "invalid bulk interval")
            intervals.append((start, end))

    require(len(intervals) == 1 and len(counts) == 2, "unexpected selection")
    begin, finish = intervals[0]
    gaps = [seconds(begin, t) for t in counts]
    require(min(gaps) > 0, "bulk job must follow both counts")
    notice = parse(data["owner_notified_date_utc"] + " 00:00:00")
    require(data["owner_reports_client_notices_date_utc"] ==
            data["client_reports_notice_date_no_zone"], "calendar dates differ")
    return {
        "rows": len(times),
        "count_to_bulk_seconds": gaps,
        "login_to_count_seconds": since_login,
        "bulk_duration_seconds": seconds(finish, begin),
        "seconds_from_printed_bulk_end_to_owner_notice_day_start": seconds(notice, finish),
        "within_horizon_under_common_second_quantization": {
            h: [within(d, float(h)) for d in gaps] for h in ("0.25", "10", "86400")
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vendor", action="store_true", help="Recheck campaign dates only")
    args = parser.parse_args()
    data = json.loads(Path(__file__).with_suffix(".json").read_text(encoding="utf-8"))
    results = compute(data)
    require(results == data["checks"], "reference results differ")
    if args.vendor:
        require(data["vendor"] == "https://trust.salesloft.com/", "unexpected vendor")
        with urlopen(data["vendor"], timeout=15) as response:
            require(response.status == 200 and response.geturl() == data["vendor"],
                    "unexpected vendor page")
            page = response.read(3_500_000)
        require(b"From August 8 to August 18, 2025" in page and
                data["campaign_dates_inclusive"] == ["2025-08-08", "2025-08-18"],
                "cannot verify campaign dates")
        print("Salesloft campaign date range checked, no recipient or task binding.")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
