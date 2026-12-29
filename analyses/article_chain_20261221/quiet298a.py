"""Offline 298A. Test a timer once per matched request, with no later activity.

All times are in microseconds. The unknown request time belongs to [a,b)
on the server clock. E is the controller's recorded end. The offset bound
B applies to the relative clock difference, not separately to each clock.
Keep a closed outer envelope for timer expiry relative to the true end:

    L = a + 250000 - E - B - 1
    U = b + 250000 - E + B + 1

The extra 1 us covers rounding two relative timestamps to nearest us.
The upper endpoint of the server second is included conservatively.
Early is certain if U < 0 and possible if L < 0. Timely is certain if
0 < L and U < 250000, possible if U > 0 and L < 250000. Late is certain
if L > 250000 and possible if U > 250000. Equality at either boundary
does not prove a strict outcome. Otherwise unclassified means that none
of the three outcomes is certain. Possible totals include certain cases.

Never clip [a,b) to the task boundaries or choose an offset using E.
Changing B does not re-link tasks. This is a retrospective, conditional
timer analysis, not a reconstruction of actual receipt or cancellation.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
SOURCE = (HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
          / 'workflow_phase_link_public/ait_mail.jsonl')
PIN = '2c565ad9481d3daaa3260d0b5c327135f6c6a7d02283c41599661397cbf5ca8d'
OUT = HERE / 'quiet298a.json'
SECOND = 1_000_000
TIMER = DEADLINE = 250_000
ROUNDING = 1
BOUNDS_MS = (0, 10, 50, 100, 250, 500, 1000)


def check(ok):
    if not ok:
        raise ValueError('inconsistent AIT projection or 298A results')


def tasks():
    raw = SOURCE.read_bytes().replace(b'\r\n', b'\n')
    check(sha256(raw).hexdigest() == PIN)
    rows = [json.loads(line) for line in raw.splitlines()]
    check(len(rows) == 128 and rows[0]['boundary_us'] == 0)
    fixed = dict(schema='Lab02-AIT-task-transition/1', task_kind='open_mail_message',
                 origin='published_normal_user_simulation', web_session_id=None,
                 clock_origin='first_selected_controller_task_start',
                 cross_host_clock_offset_bound_us=None, controller_clock_accuracy_us=None,
                 service_timestamp_granularity_us=SECOND, server_request_matches=1,
                 phase_reference_scope='this_simulated_task_only',
                 controller_receipt_time=None, http_status=200)
    check(len({row['controller_run'] for row in rows}) == 1)
    seen, periods, data = set(), set(), []
    previous = -1
    for start, stop in zip(rows[::2], rows[1::2], strict=True):
        check(start['task'] == stop['task'] and start['task'] not in seen)
        seen.add(start['task'])
        check(start['request_second_us'] == stop['request_second_us'])
        a, b = start['request_second_us']
        s, e = start['boundary_us'], stop['boundary_us']
        check(all(type(t) is int for t in (a, b, s, e)))
        check(previous < s < e and b-a == SECOND and (a, b) not in periods)
        check(a < e and b > s)  # Only validate the published matching criterion.
        periods.add((a, b))
        previous = e
        for row in (start, stop):
            check(all(row[k] == v for k, v in fixed.items()))
        check(start['boundary'] == 'begin' and start['scoped_q_after'] == 'q0'
              and start['state_after'] == 'open_mail_in_progress')
        check(stop['boundary'] == 'end' and stop['scoped_q_after'] is None
              and stop['state_after'] == 'unknown')
        data.append((a, b, s, e))
    check(len(data) == len(seen) == len(periods) == 64)
    check(sum(s <= a and b <= e for a, b, s, e in data) == 49)
    return data


def classify(low, high):
    check(low <= high)
    certain = (high < 0, 0 < low and high < DEADLINE, low > DEADLINE)
    possible = (low < 0, high > 0 and low < DEADLINE, high > DEADLINE)
    check(sum(certain) <= 1 and all(not x or y for x, y in zip(certain, possible)))
    return dict(certain_early=int(certain[0]), certain_timely=int(certain[1]),
                certain_late=int(certain[2]), uncertain=int(not any(certain)),
                possible_early=int(possible[0]), possible_timely=int(possible[1]),
                possible_late=int(possible[2]),
                crosses_both=int(possible[0] and possible[2]))


def summary(data, bound_ms):
    total = Counter()
    error = bound_ms * 1000 + ROUNDING
    for a, b, _, end in data:
        low = a + TIMER - end - error
        high = b + TIMER - end + error
        total.update(classify(low, high))
    check(sum(total[k] for k in ('certain_early', 'certain_timely', 'certain_late',
                                'uncertain')) == len(data))
    return dict(offset_bound_ms=bound_ms, envelope_width_us=SECOND+2*error, **total)


def score():
    data = tasks()
    results = [summary(data, b) for b in BOUNDS_MS]
    for left, right in zip(results, results[1:]):
        for key in ('early', 'timely', 'late'):
            check(left['certain_'+key] >= right['certain_'+key])
            check(left['possible_'+key] <= right['possible_'+key])
    return dict(source=SOURCE.name, sha256_lf=PIN, tasks=len(data), controller_runs=1,
                entire_request_second_inside=49, rounding_bound_us=ROUNDING,
                timer_us=TIMER, strict_timely_us=[0, DEADLINE],
                possible_includes_certain=True, offset_measured=False,
                observer_receipt_measured=False, fixed_retrospective_matches=True,
                results=results)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    text = json.dumps(score(), indent=2, sort_keys=True, allow_nan=False) + '\n'
    if sys.argv[1:]:
        with OUT.open('x', encoding='utf-8', newline='\n') as f:
            f.write(text)
    check(OUT.read_text(encoding='utf-8') == text)
    print(sha256(text.encode()).hexdigest())
