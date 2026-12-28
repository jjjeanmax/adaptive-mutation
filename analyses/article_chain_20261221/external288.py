"""Only published counts and dates. No person, patient or access logs."""
from datetime import date
from fractions import Fraction
from math import sqrt
import sys
from pathlib import Path
from capture288 import HERE, a, check, verify_or_write

INCIDENT = 'https://oipc.sk.ca/investigation-report-082-2026-part-ii/'
POLICIES = 'https://doi.org/10.1001/jamanetworkopen.2022.7247'


def interval(n, hits):
    z = 1.959963984540054
    p = hits / n
    center = (p+z*z/(2*n))/(1+z*z/n)
    half = z*sqrt(p*(1-p)/n+z*z/(4*n*n))/(1+z*z/n)
    return [center-half,center+half]


def calculate():
    end = date(2025,2,7)
    last = date(2025,3,6)
    revoke = date(2025,4,11)
    check(end < last < revoke)
    rows = {}
    for group,n,hits,events in [('warned',219,4,4),('control',225,90,326)]:
        check(0 < hits <= min(events,n))
        rows[group] = dict(employees=n, repeaters=hits, repeat_events=events,
                           share=hits/n, wilson95=interval(n,hits),
                           mean_including_first=(n+events)/n)
    w,base = Fraction(4,219),Fraction(90,225)
    check(round(rows['warned']['mean_including_first'],2)==1.02)
    check(round(rows['control']['mean_including_first'],2)==2.45)
    return dict(incident=dict(source=INCIDENT, paragraphs=[7,10,11,12,13,14,37,38,44],
                 employment_end=end.isoformat(), last_reported_access=last.isoformat(),
                 revocation=revoke.isoformat(), end_to_last=(last-end).days,
                 last_to_revocation=(revoke-last).days,end_to_revocation=(revoke-end).days),
                policies=dict(source=POLICIES, groups=rows, difference=float(w-base),
                              risk_ratio=float(w/base), relative_reduction=float(1-w/base)),
                code=a.c.digest(Path(__file__)), phase_accuracy=None, autonomous=None,
                estimate_delivery=None, predictions=None, our_policy_effect=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(HERE/'external288.json',calculate(),len(sys.argv)>1))
