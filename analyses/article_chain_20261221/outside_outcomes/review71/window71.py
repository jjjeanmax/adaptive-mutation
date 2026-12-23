"""Bounds from manually transcribed published dates, never attributed task intervals."""
from datetime import date
import json
from pathlib import Path


# Transcription by event, not by date of the later public reports. See README.md.
DATES = {
    "activity": "2026-06-18", "notice_local": "2026-09-10", "notice_utc": "2026-09-09",
    "opened": "2026-09-11", "internal": "2026-09-14", "offline": "2026-09-15",
    "minister": "2026-09-17", "agent_asd": "2026-09-20", "exchange": "2026-09-22",
    "technical": "2026-09-24",
}
PAIRS = [
    ("activity", "notice_local"), ("notice_local", "opened"), ("notice_local", "offline"),
    ("notice_local", "agent_asd"), ("offline", "agent_asd"), ("offline", "technical"),
    ("agent_asd", "technical"), ("exchange", "technical"),
]


def hour_range(key, uncertain):
    # Half-open interval on a UTC time axis. AEST is UTC+10.
    base = date.fromisoformat(DATES[key]).toordinal()*24
    if key == "notice_local":
        utc = date.fromisoformat(DATES["notice_utc"]).toordinal()*24
        return max(base-10, utc), min(base+14, utc+24)
    return (base-14, base+24+12) if uncertain else (base-10, base+14)


def bounds(left, right, uncertain=False):
    a, b = hour_range(left, uncertain)
    c, d = hour_range(right, uncertain)
    if not (a < b and c < d):
        raise ValueError("inconsistent time zones")
    # The explicitly documented ordering constrains the lag to be nonnegative.
    return [max(0, c-b), d-a]


def crosscheck(left, right):
    delta = (date.fromisoformat(DATES[right])-date.fromisoformat(DATES[left])).days
    # In local AEST civil hours the notice is between midnight and 10 am.
    left_hours = range(10 if left == "notice_local" else 24)
    right_hours = range(10 if right == "notice_local" else 24)
    starts = [24*delta+j-i for i in left_hours for j in right_hours]
    return [min(starts)-1, max(starts)+1]


def audit():
    result = {}
    for pair in PAIRS:
        point = bounds(*pair)
        expanded = bounds(*pair, uncertain=True)
        if point != crosscheck(*pair) or not expanded[0] <= point[0] < point[1] <= expanded[1]:
            raise ValueError("inconsistent bounds")
        result[" to ".join(pair)] = [point, expanded]
    return result


if __name__ == "__main__":
    result = audit()
    if json.loads(Path(__file__).with_name("bounds.json").read_bytes()) != result:
        raise ValueError("bounds changed")
    print(json.dumps(result, indent=2))
