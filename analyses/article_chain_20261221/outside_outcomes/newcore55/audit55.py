"""Read the published six-row example. Never use approval as a pre-call input."""
from collections import Counter
import html
import json
from pathlib import Path
import re
import sys
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
FACTS = json.loads((HERE / 'facts.json').read_bytes())
DAY = 86400_000


def require(ok):
    if not ok:
        raise ValueError('inconsistent public observation')


def verify_page(facts):
    """Optional source check. Offline tests do not fetch or execute remote content."""
    with urlopen(facts['url'], timeout=20) as stream:
        page = stream.read(4_000_000).decode()
    extracted = []
    for row in re.findall(r'<tr\b.*?</tr>', page, re.S):
        cells = [html.unescape(re.sub(r'<.*?>', '', x)).strip()
                 for x in re.findall(r'<td\b.*?>(.*?)</td>', row, re.S)]
        if len(cells) != 4 or cells[1] != facts['operation']:
            continue
        match = re.fullmatch(r'Day (\d+), (\d+):(\d\d) (am|pm)', cells[0])
        require(match)
        day, hr, minute, meridiem = match.groups()
        hour = int(hr) % 12 + 12 * (meridiem == 'pm')
        status, result = cells[2].split(', ')
        require(status.lower() == facts['initial'])
        approved = {'approved by owner': 'approved', 'expired': 'expired'}[result]
        label = {'Yes': True, 'No': False}[cells[3].split(',')[0]]
        extracted.append([int(day), f'{hour:02}:{minute}', label, approved])
    require(extracted == facts['first_account'])
    first = page.index(facts['launch_times_in_report_order'][0])
    paragraph = page[first:first+240]
    require(re.findall(r'\d\d:\d\d:\d\d', paragraph) == facts['launch_times_in_report_order'])
    require('between eight and thirteen seconds' in paragraph and facts['reported_lag_seconds'] == [8, 13])


def at(day, stamp):
    h, m, *rest = map(int, stamp.split(':'))
    return (day-1)*DAY + ((h*60+m)*60 + (rest or [0])[0])*1000


def windows(facts, rounding=False):
    # Days inferred from order with a midnight rollover. A printed VM second
    # spans 1000 possible milliseconds, not a known instant.
    day, previous = 1, ''
    lo, hi = facts['reported_lag_seconds']
    possible = []
    for stamp in facts['launch_times_in_report_order']:
        day += stamp < previous
        previous = stamp
        t = at(day, stamp)
        possible.append((t+lo*1000, t+1000+hi*1000))
    minutes = [at(d, m) - 30000*rounding for d, m, _, _ in facts['first_account']]
    return possible, minutes


def overlaps(facts, rounding=False, offset_ms=0):
    possible, minutes = windows(facts, rounding)
    return [[max(0, min(b+offset_ms, m+60000) - max(a+offset_ms, m)) for m in minutes]
            for a, b in possible]


def offset_bounds(facts, rounding=False):
    # Sensitivity only, conditional on the five pairings stated in the text.
    # Solve strict overlap for one common integer-ms shift of the launch log.
    possible, minutes = windows(facts, rounding)
    require(len(possible) == len(minutes)-1)
    pairs = list(zip(possible, minutes[1:]))
    lower = max(m-b+1 for (a, b), m in pairs)
    upper = min(m+60000-a-1 for (a, b), m in pairs)
    return [lower, upper] if lower <= upper else None


def audit(facts):
    # This is one account and one initial gateway action. Time, absence of a
    # selected VM line, request status and later outcome are not features.
    labels = Counter(row[2] for row in facts['first_account'])
    require(set(labels) == {True, False})
    budgets = [labels[b]//20 for b in (True, False)]
    result = dict(total=sum(labels.values()), owner_requested=labels[True],
                  other=labels[False], best_constant=max(labels.values()),
                  exclusions_allowed_by_group=budgets,
                  admissible_singletons=sum(labels[b] <= labels[b]//20 for b in labels),
                  phase_labels=0, measured_issue_times=0)
    for rounding, key in [(False, 'truncate'), (True, 'nearest')]:
        matrix = overlaps(facts, rounding)
        result[key] = dict(overlap_ms=matrix, common_shift_ms=offset_bounds(facts, rounding),
                           compatible_launches=sum(any(row) for row in matrix))
    return result


if __name__ == '__main__':
    if sys.argv[1:] == ['--verify-source']:
        verify_page(FACTS)
    else:
        require(not sys.argv[1:])
    report = audit(FACTS)
    require(report == json.loads((HERE / 'result.json').read_bytes()))
    print(json.dumps(report, sort_keys=True))
