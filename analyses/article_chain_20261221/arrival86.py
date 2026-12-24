"""Separate early coincidences from answers after at least one post-change arrival."""
from bisect import bisect_left,bisect_right
from collections import Counter
from pathlib import Path
import sys
from cadence85 import HERE,P,GRID,DENSE,PHASES,PROFILES,ns,timeline,LIMIT,read,runs,check,write

FILES = {'ordered':(P/'delivery_trace.json',GRID),'background':(P/'background_trace.json',GRID),
         'pace':(HERE/'pace86_trace.json',GRID),'ordered50':(HERE/'ordered85.json',DENSE),
         'background50':(HERE/'background85.json',DENSE)}


def counts(row,received,occurred):
    cuts,delivery,calls = row['cuts'],row['arrivals'],row['calls']
    result = [Counter() for q in PHASES]
    for t,q,end in row['segments'][1:]:
        c = result[q]
        c['changes'] += 1
        i = bisect_left(received,t)
        j = i
        while j<len(received) and occurred[j]<t:
            j += 1
        first = received[i] if i<len(received) else end
        created = received[j] if j<len(received) else end
        before = bisect_left(cuts,end)
        last = min(before,bisect_right(cuts,t+LIMIT))
        possible = range(bisect_right(cuts,t),last)
        valid = [k for k in possible if delivery[k]<end and delivery[k]<=t+LIMIT]
        correct = [k for k in valid if calls[k]==q]
        c['any_arrival'] += int(first<end and first<=t+LIMIT)
        c['opportunity_at_cut'] += int(any(first<cuts[k] for k in possible))
        c['opportunity_delivered'] += int(any(first<cuts[k] for k in valid))
        c['hit'] += int(bool(correct))
        c['first_before_arrival'] += int(bool(correct) and cuts[correct[0]]<=first)
        c['hit_after_arrival'] += int(any(first<cuts[k] for k in correct))
        c['hit_after_occurrence'] += int(any(created<cuts[k] for k in correct))
        c['latest_after_occurrence'] += int(bool(valid) and created<cuts[valid[-1]] and calls[valid[-1]]==q)
    return result


def verify(records):
    out = {}
    for name,(path,grid) in FILES.items():
        by_profile = {p:[Counter() for q in PHASES] for p in PROFILES}
        for r,(rid,obs) in zip(records,read(path)['runs'],strict=True):
            check(r['run_id']==rid,'run')
            times = sorted((ns(e['received_s']),ns(e['occurred_s'])) for e in r['events'])
            check(all(0<=a<=b for b,a in times),'clock')
            got = counts(timeline(r,grid,obs),*zip(*times))
            for group,row in zip(by_profile[r['profile']],got):
                group.update(row)
        total = Counter()
        for rows in by_profile.values():
            for row in rows:
                total.update(row)
        check(total['changes']==2594,'reference')
        if name=='pace':
            hit = sum(x['timing']['delivered_250ms_before_next']
                      for p,x in read(HERE/'pace86_result.json').items() if p in PROFILES)
        else:
            hit = read(HERE/'cadence85_result.json')[name.removesuffix('50')]['0'][
                'dense' if name.endswith('50') else 'base']['hit']
        check(total['hit']==hit,'changed hit count')
        out[name] = dict(total=total,profiles=by_profile)
    return out


if __name__=='__main__':
    data = verify(runs(Path(sys.argv[1]),'r06'))
    dest = HERE/'arrival86.json'
    if sys.argv[2:]==['--write']:
        write(dest,data)
    else:
        check(data==read(dest),'changed arrivals')
    for name,row in data.items():
        print(name,row['total'])
