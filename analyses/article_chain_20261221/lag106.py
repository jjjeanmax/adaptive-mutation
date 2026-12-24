"""Post hoc timing split of the failing chain cells. No labels enter prediction."""
from collections import Counter
from pathlib import Path
import sys
import score106 as s


def reasons(ts,qs,item):
    cut,end,call,off,q = item
    final = cut+off*s.STEP
    s.require(0<=cut<=final<=end<s.r.HORIZON,'time')
    i = s.bisect_left(ts,cut)-1
    j = s.bisect_left(ts,final)-1
    k = s.bisect_right(ts,end)-1
    s.require(0<=i<=j<=k and call==q,'interval or expired')
    if q==6:
        label = 'unknown'
    elif q==qs[k]:
        label = 'hit'
    else:
        label = 'wrong'
    period = 'unchanged' if k==i else 'waiting' if k==j else 'processing' if j==i else 'both'
    return qs[k], label, period, qs[i]==q, qs[j]==q


def run(root):
    source = s.read('chain106_result')
    s.require(source['traces']['chain']==s.sha(s.bench.HERE/'chain106_trace.json'),'trace')
    series = {}
    for uid,_,_,measurements,pins in s.checked('chain')[36:]:
        log,times,_ = s.timed(measurements)
        s.require(uid not in series,'duplicate')
        series[uid] = s.old.replay(log,times,'repeated',pins['repeated'],selector=s.select)
    refs = s.r.s.records(root,'r06')
    s.require(set(refs)==set(series),'coverage')
    rows = []
    for profile,q,ms,cell in source['r06']['repeated']['views']['raw']['failures']:
        count,streams,kind,old,details = Counter(),Counter(),Counter(),Counter(),Counter()
        for uid,(p,ts,qs,_) in refs.items():
            if p!=profile:
                continue
            flags = set()
            for item in series[uid][ms//50::4]:
                if item[1]>=s.r.HORIZON:
                    continue
                actual,label,period,first,last = reasons(ts,qs,item)
                if actual!=q:
                    continue
                count[label]+=1
                flags.add(label)
                details[label+'_'+period]+=1
                if label=='wrong':
                    kind['q'+str(item[4])]+=1
                    old['matched_request']+=first
                    old['matched_last_cut']+=last
                    old['matched_neither']+=not (first or last)
            streams.update(flags)
        s.require(sum(count.values())==cell['use_n'] and cell['use_late']==0 and
                  all(count[k]==cell['use_'+k] for k in ('hit','unknown','wrong')),'score mismatch')
        rows.append(dict(profile=profile,phase=q,offset_ms=ms,total=count,streams=streams,
                         wrong_code=kind,earlier_agreement=old,when=details))
    return dict(trace=source['traces']['chain'],retrospective=True,rows=rows)


if __name__ == '__main__':
    folder,*flags=sys.argv[1:]
    s.stats.write('lag106_result',run(Path(folder)),flags)
