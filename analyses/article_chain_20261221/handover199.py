"""Cross-check first positions against actual episode bounds, without an oracle in inference."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score199c as replay
from score199 import c, digest, check, HERE, save, reference, groups, archives
from handover144 import WINDOW, segments
from score198 import unpack


def report(root):
    check(digest(HERE/'stream199.json')==replay.SEAL)
    doc = c.read('stream199')
    check(doc['pins']==replay.live.pins())
    stat = Counter()
    cells = defaultdict(Counter)
    paired = Counter()
    for i,rec in enumerate(archives.m.source(root)):
        refs = reference(rec)
        cases = list(segments(rec,refs,stat))
        _,first = groups(refs)
        for mode in ('single','bursts'):
            raw = doc['records'][f'{mode}/{i}/true']['columns']
            prev,stable = (unpack({'masks':v},len(refs)) for v in raw[1:])
            valid = set()
            for case in cases:
                later = [j for j in case.calls if refs[j][0]>case.start]
                if later:
                    valid.add(later[0])
                for name,est in (('base',prev),('stable',stable)):
                    mark = Counter(n=1)
                    if later:
                        j = later[0]
                        truth = 1<<case.phase
                        check(refs[j][3]==case.phase)
                        hit = est[j]==truth
                        both = case.prior is not None and hit and est[case.prior]==1<<refs[case.prior][3]
                        mark.update(first=1,right=int(hit),excluded=int(not est[j]&truth),
                                    changed=int(stable[j]!=prev[j]),
                                    in_window=int(refs[j][0]-case.start<WINDOW),
                                    positive_slack=int(refs[j][0]<refs[j][1]),
                                    first_usable=int(hit and refs[j][0]<refs[j][1]),
                                    any_hit=int(any(est[k]==truth and refs[k][0]-case.start<WINDOW
                                                    for k in later)),
                                    available=int(case.prior is not None),both=int(both))
                    for suffix in ('all',f'q{case.phase}'):
                        cells[f'{mode}/{name}/{suffix}'].update(mark)
            check(valid=={j for j in first if refs[j][3]!=0})
            paired[mode]+=len(first-valid)
    check(stat['changes']==108 and paired=={'single':3,'bursts':3})
    return dict(observed=stat,first_in_other_episode=paired,counts=cells,
                stream=replay.SEAL,network_timeliness=None)


if __name__ == '__main__':
    save('handover199',report(Path(sys.argv[1])),sys.argv[2:])
