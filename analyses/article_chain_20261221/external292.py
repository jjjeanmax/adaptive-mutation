"""Reproduce aggregate calculations for Jiang et al., doi:10.1001/jamanetworkopen.2022.7247."""
from fractions import Fraction
import json
from pathlib import Path
import sys


OUT = Path(__file__).with_suffix('.json')
# Results and Figure 2B. Staff, repeaters, repeated events, same-patient repeats.
WARNED = (219, 4, 4, 4)
CONTROL = (225, 90, 326, 313)


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def bounds(n, r, events, same):
    check(0 < r <= n and events >= r and 0 <= same <= events)
    other = events - same
    lo, hi = max(int(same > 0), r - other), min(r, same)
    # Enumerate feasible counts of staff in each of the three nonempty
    # exposure categories, without reconstructing any employee histories.
    feasible = set()
    for only_same in range(r + 1):
        for only_other in range(r - only_same + 1):
            both = r - only_same - only_other
            a, b = only_same + both, only_other + both
            if (a <= same and b <= other and bool(a) == bool(same)
                    and bool(b) == bool(other)):
                feasible.add(a)
    check(feasible == set(range(lo, hi + 1)))
    return lo, hi


def pct(x):
    return round(float(100*x), 6)


def group(row):
    n, r, events, same = row
    limits = bounds(*row)
    return dict(staff=n, repeaters=r, repeat_events=events,
                same_patient_events=same, other_patient_events=events-same,
                any_repeat_staff_pct=pct(Fraction(r, n)),
                same_patient_share_of_events_pct=pct(Fraction(same, events)),
                same_patient_repeat_staff_bounds=limits,
                same_patient_repeat_staff_pct_bounds=[pct(Fraction(i, n)) for i in limits])


def run():
    check(WARNED[0]+CONTROL[0] == 444)
    w, c = group(WARNED), group(CONTROL)
    wl, wh = w['same_patient_repeat_staff_bounds']
    cl, ch = c['same_patient_repeat_staff_bounds']
    def diff(a, b):
        return pct(Fraction(a, w['staff']) - Fraction(b, c['staff']))
    return dict(doi='10.1001/jamanetworkopen.2022.7247',
                scope='published counts only, no individual phase or session labels',
                warning=w, control=c,
                any_repeat_warning_minus_control_pp=diff(w['repeaters'], c['repeaters']),
                same_patient_repeat_warning_minus_control_pp_bounds=[diff(wl,ch),diff(wh,cl)])


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    result = json.dumps(run(), sort_keys=True, indent=2) + '\n'
    if sys.argv[1:]:
        with OUT.open('x', encoding='utf-8', newline='\n') as f:
            f.write(result)
    check(OUT.read_text(encoding='utf-8') == result)
    print(result, end='')
