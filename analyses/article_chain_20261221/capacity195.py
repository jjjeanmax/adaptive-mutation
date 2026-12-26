"""Post-hoc temporal capacity with perfect phase observations, no classifiers.

An upper bound for detecting a direction from both sides of one transition,
while allowing one arbitrary erroneous group. Ignore the six-point cap,
link drops, input processing, overlap and delivery expense (optimistic).
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score195 as s
from score195 import p, c, check, save, GATE


def capacity(timeline):
    # Distinct registration times per side. In the optimistic ordered view a
    # tied group may count on both sides, so this is not an achievable score.
    observations = defaultdict(set)
    for actor,stamp,k,_ in timeline.targets:
        if actor:
            observations[k].add(stamp[0])
    for k,(time,_) in enumerate(timeline.events,1):
        a,b = timeline.owner[k]
        before = {t for t in observations[k-1] if a<=t<=time}
        after = {t for t in observations[k] if time<=t<=b and t-time<GATE}
        strict = {t for t in after if t>time}
        has_two = len(before)>=2 and len(after)>=2
        yield timeline.phases[k],dict(
            n=1, no_later=int(not strict), no_prior=int(not before),
            two_prior=int(len(before)>=2), two_after=int(len(after)>=2),
            one_each=int(bool(before and strict)), two_each=int(has_two),
            two_each_strict=int(len(before-{time})>=2 and len(strict)>=2),
            insufficient_both=int(len(before)<2 and len(after)<2),
            prior_only_short=int(len(before)<2<=len(after)),
            later_only_short=int(len(after)<2<=len(before)))


def report(folder, root):
    s.order.provenance(root)
    out = defaultdict(lambda:defaultdict(Counter))
    counts = c.read('score195')['origins']
    for part in p.PARTS:
        for record in p.archives.series(folder,root,part):
            raw = (p.archives.m.incoming(record) if part=='r08b'
                   else p.archives.historical_inputs(record))
            rows,_,_ = s.facts(record,part)
            groups = c.r.batches(raw)
            for view in (('primary','ordered') if part=='r08b' else ('primary',)):
                timeline = s.Timeline(record,rows,groups,view=='ordered')
                for q,v in capacity(timeline):
                    for tag in ('all',f'q{q}'):
                        out[part+'/'+view][tag].update(v)
    for key,cells in out.items():
        part,view = key.split('/')
        name = 'answer' if part=='r08b' else 'explicit'
        baseline = counts[f'{part}/clean/{name}/{view}']
        for q,cell in cells.items():
            n = cell['n']
            check(n==baseline['changes' if q=='all' else q])
            check(0<=cell['two_each_strict']<=cell['two_each']<=cell['one_each']<=n)
            check(cell['two_each']+cell['insufficient_both']+
                  cell['prior_only_short']+cell['later_only_short']==n)
    return dict(bound=out, source='reference and episode timestamps only', prediction=None)


if __name__ == '__main__':
    save('capacity195',report(*map(Path,sys.argv[1:3])),sys.argv[3:])
