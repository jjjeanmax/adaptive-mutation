"""Cross-index a first later observation with its existing local time measurement.

Never sum archive and service clocks. Never transfer 190 timing to 195.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import score190 as t
from score190 import c, HERE, check, digest, save
from score179t import bounds
from handover144 import WINDOW, segments


def flags(groups, tape, refs, arm, control):
    values = []
    for (_,items),(_,arms) in zip(groups,tape,strict=True):
        for j,(index,_,_) in enumerate(items):
            check(index==len(values))
            row = arms[arm][0][1][j]
            mask = arms[arm][2][j]
            first,repeat = (arms[k][0][1][j][7] for k in (control,4))
            window = bounds(row,first,repeat)
            reason, = (k for k in ('closed','one_step','sampling','absent','delivered')
                       if window[k])
            check(mask==row[10] or not row[11])
            values.append((mask, reason))
    check(len(values)==len(refs))
    return values


def classify(case, refs, results):
    changes = Counter(changes=1)
    later = [j for j in case.calls if refs[j][0]>case.start]
    if not later:
        changes['empty']=1
        return changes
    j = later[0]
    target = 1 << case.phase
    mask, reason = results[j]
    check(refs[j][3]==case.phase)
    right = mask==target
    inside = refs[j][0]-case.start<WINDOW
    delivered = reason=='delivered'
    changes.update(first=1,right=int(right),excluded=int(not target & mask),
                   ambiguous=int(mask.bit_count()>1),local=int(delivered),
                   right_local=int(delivered and right),first_in_250=int(inside),
                   right_in_250=int(inside and right),joint=int(inside and delivered and right),
                   first_tied=int(len(later)>1 and refs[j][0]==refs[later[1]][0]),
                   archive_slack=int(refs[j][1]>refs[j][0] and inside))
    if right and inside:
        changes['right_'+reason]+=1
    if case.prior is not None:
        k = case.prior
        check(refs[k][3]!=case.phase and refs[k][-1]<case.start)
        before, prior_reason = results[k]
        other = before==1<<refs[k][3]
        both = right and other
        both_local = both and delivered and prior_reason=='delivered'
        changes.update(prior=1,both=int(both),both_local=int(both_local),
                       both_joint=int(both_local and inside))
    changes['any_joint']=int(any(
        refs[k][0]-case.start<WINDOW and results[k]==(target,'delivered') for k in later))
    return changes


def check_recording(record, refs, results):
    correct = sum(m==1<<r[3] for r,(m,_) in zip(refs,results,strict=True))
    delivered = sum(z=='delivered' for _,z in results)
    primary = sum(z=='delivered' and m==1<<r[3] for r,(m,z) in zip(refs,results,strict=True))
    record.update(n=len(refs),issue_right=correct,delivered=delivered,primary=primary)


def report(root):
    source = c.read('score190')
    check(source['time']==t.TIME)
    archives = iter(c.model.b.m.source(root))
    stats = defaultdict(lambda:defaultdict(Counter))
    counts = Counter()
    recorded = defaultdict(Counter)
    last = -1
    for i,tag,groups,tape,refs,_,_ in t.verified(root):
        if i!=last:
            check(i==last+1)
            rec = next(archives)
            check(refs==t.reference(rec))
            cases = list(segments(rec,refs,counts))
            last = i
        for arm in t.LIVE:
            for control in (0,2):
                k = tag+'/'+t.NAMES[arm]
                suffix = '/plain' if control==2 else ''
                key = k+suffix
                results = flags(groups,tape,refs,arm,control)
                check_recording(recorded[key],refs,results)
                for case in cases:
                    row = classify(case,refs,results)
                    for group in ('all','q'+str(case.phase)):
                        stats[key][group].update(row)
    check(next(archives,None) is None and counts['changes']==108 and counts['outside_horizon']==8)
    for k, subtotal in recorded.items():
        name = k.replace('/plain','/all/plain') if k.endswith('/plain') else k+'/all'
        check(all(value==source['scores'][name][label] for label,value in subtotal.items()))
        v = stats[k]['all']
        check((v['changes'],v['first'],v['empty'],v['prior'])==(108,90,18,65))
        check(v['joint']<=v['any_joint']<=v['first_in_250'])
        check(v['right_in_250']==sum(v['right_'+x] for x in
                                     ('closed','one_step','sampling','absent','delivered')))
    return dict(time190=t.TIME, archive=counts, checks=recorded, stats=stats,
                common_clock=None, timing_of_195=None)


if __name__ == '__main__':
    save('handover195', report(Path(sys.argv[1])), sys.argv[2:])
