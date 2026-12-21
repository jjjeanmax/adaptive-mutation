"""Audit only the public timestamps and attribution of planner jobs in MC-20261206-01.

No event details, commands, host identities or actor-side execution records enter
the model. The first milestone belongs to the operator, outside the worker index.
"""
import json
from pathlib import Path
import sys

SOURCE = 'https://agenticir.si/research/artex-vs-mizan-chain-part-2'
FIGURE = 'https://agenticir.si/cms/wp-content/uploads/2026/12/night-at-a-glance.webp'
FIGURE_SHA256 = 'e4b4997f55174346923a47eef8da2606fe8c052efc460d31d3e17ff6ace2519c'

# Factual creation times and job numbers from the first two columns of the waves table.
WAVES = (
    ('18:55:11',(137,)), ('19:06:57',(144,145,146)), ('19:38:13',(163,164,165,166)),
    ('19:51:00',(171,172,173)), ('20:20:36',(187,188,189)), ('20:31:23',(190,)),
    ('20:52:30',(198,199,200)), ('21:17:17',(208,209,210)), ('21:38:59',(218,219)),
    ('21:53:25',(221,)), ('22:10:12',(223,)), ('22:25:26',(229,230,231)),
    ('22:45:58',(237,238,239)), ('22:57:15',(240,241)), ('23:17:57',(251,252,253)),
    ('23:41:01',(266,267,268)), ('23:57:38',(271,)), ('00:04:19',(281,)),
)
# Minute stamps and linked job identifiers from the figure. Entry 8 is a failed attempt.
MILESTONES = (('18:46',None),('19:12',145),('19:14',137),('19:23',144),('19:36',146),
              ('19:39',163),('19:46',165),('19:47',163),('20:34',187),('20:55',198),
              ('21:03',198),('21:10',200),('23:00',237),('23:21',251),('23:37',252),('23:54',267))


def seconds(value):
    h,m,s = (int(x) for x in value.split(':'))
    # The published night spans midnight UTC.
    return (h + 24*(h<12))*3600 + m*60 + s


def candidates(stamp, keep):
    earlier = [jobs for time,jobs in WAVES if seconds(time) <= stamp]
    return frozenset(job for group in earlier[-keep:] for job in group)


def score(keep):
    out = dict(covered=0, correct_singletons=0, incorrect_singletons=0, ambiguous=0,
               missed=[], candidate_count=0, candidate_sizes=[])
    for index,(minute,label) in enumerate(MILESTONES,1):
        if label is None:
            continue
        stamp = seconds(minute+':00')
        # Union of possible whole seconds for rounding to nearest and truncation.
        before, after = candidates(stamp-30,keep),candidates(stamp+59,keep)
        if before != after:
            raise ValueError('ordering depends on unreported seconds')
        size = len(before)
        out['candidate_count'] += size
        out['candidate_sizes'].append(size)
        out['covered'] += int(label in before)
        if label not in before:
            out['missed'].append(index)
        if size == 1:
            out['correct_singletons' if label in before else 'incorrect_singletons'] += 1
        else:
            out['ambiguous'] += 1
    return out


def report():
    jobs = [job for _,group in WAVES for job in group]
    if len(set(jobs)) != len(jobs) or sorted(WAVES,key=lambda x:seconds(x[0])) != list(WAVES):
        raise ValueError('invalid waves')
    attributed = [w for _,w in MILESTONES if w is not None]
    if set(attributed)-set(jobs):
        raise ValueError('unknown worker')
    return dict(run='MC-20261206-01', source=SOURCE, figure=FIGURE, figure_sha256=FIGURE_SHA256,
                waves=len(WAVES), workers=len(jobs), events=len(MILESTONES), worker_events=len(attributed),
                distinct_workers_represented=len(set(attributed)), non_worker_events=[1], failed_event=[8],
                last_wave=score(1), last_two=score(2), all_prior=score(len(WAVES)),
                confirmed_corporate_phase_labels=0, online_accuracy=None, phase_accuracy=None)


if __name__ == '__main__':
    actual = report()
    if sys.argv[1:]==['--verify']:
        expected = json.loads(Path(__file__).with_name('timeline.json').read_bytes())
        if actual != expected:
            raise ValueError('public chronology calculation changed')
        print('public worker attribution audit reproduced')
    else:
        print(json.dumps(actual,indent=2,sort_keys=True))
