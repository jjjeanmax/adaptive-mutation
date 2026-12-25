"""Post hoc localization of the apparent reduction in phase exclusions."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import scored146 as s
from scored146 import audit, exp, ref, digest, read, save, check, HERE, p


def localize(root):
    audit.provenance(root)
    check(digest(HERE/'times146.json')==s.PIN)
    data = read(exp.NAME)
    results = read('scored146')
    check(data['pins']==exp.pins() and results['trace']==s.PIN)
    out = defaultdict(Counter)
    for i,run in enumerate(p.m.source(root)):
        tags = audit.ordering(run)
        labels = ref.reference(run)
        for mode in exp.MODES:
            rows = p.unpack(data['batches'][f'256/{mode}/{i}'][0])
            for tag,x,m in zip(tags,labels,rows,strict=True):
                for part in ('all',tag):
                    c = out[mode+'/'+part]
                    s.compare(c,m[1],m[2],x[3])
                    if m[2]!=m[4]:
                        c['extra'] += 1
                        c['added_unique_correct'] += int(m[4]==1<<x[3])
                        c['excludes_routine'] += int(not m[4]&1)
                        c['excluded_routine_already'] += int(not m[2]&1)
                    if m[1]!=m[2] and tag=='before':
                        c['correct_before'] += int(m[1]==1<<x[4])
    for mode in exp.MODES:
        check(out[mode+'/all']['n']==6088)
        row = results['comparisons'][f'256/{mode}/primary/cautious/all']
        check(all(out[mode+'/all'][k]==v for k,v in row.items()))
        for k,v in out[mode+'/all'].items():
            check(sum(out[mode+'/'+t][k] for t in ('apart','before','after'))==v)
    return dict(trace=s.PIN,results=out)


if __name__=='__main__':
    save('coincidence146',localize(Path(sys.argv[1])),sys.argv[2:])
