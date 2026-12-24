"""Paired diagnostic only. Never fill missing observations for scored replays."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from start_score112 import s, stats, require, archived, b, marks, selector, prefix


def post(e):
    return e['source']=='http' and e['method']=='POST' and e['status']==200


def stamp(e):
    return round(e['occurred_s']*1_000_000_000)


def restore_control(events, raw, i):
    end = (i+4)/20
    saved = [e for e in events if e['received_s']<end]
    original = [e for e in raw if e['received_s']<end]
    eligible = [e for e in original if post(e) and end-.120 <= e['occurred_s']]
    missing = [e for e in eligible if not any(post(r) and stamp(r)==stamp(e) for r in events)]
    # Restore a single receipt to the auxiliary flag only. Do not feed undelayed
    # records into either estimator or modify their archived score channels.
    def mark(rows):
        return marks(sorted(rows,key=lambda e:e['received_s']),i+1)[-1]
    result = dict(post=len(eligible),lost=len(missing),input=mark(saved),original=mark(original))
    result['single_restorations']=[mark(saved+[e]) for e in missing]
    return result


def compare(root):
    count=0
    updates=[]
    for r,events,_,rows,pins in archived(root,'start'):
        if r['scenario']!=0:
            continue
        count+=1
        log,times,_=s.timed(rows)
        flags=marks(events,len(log))
        old=s.old.replay(log,times,'confirm',pins['confirm'],selector=selector(flags))
        ref=[(i+c[3],c[4]) for i,c in enumerate(old)]
        fn=prefix(log,flags,ref,'entry')
        new=s.old.replay(log,times,'entry',pins['entry'],selector=fn)
        for i,(before,after) in enumerate(zip(old,new,strict=True)):
            if before==after:
                continue
            raw,_,_=b.transform(r,'clean')
            check=restore_control(events,raw,i)
            altered=list(flags)
            altered[i]=check['original']
            k,q=prefix(log,altered,ref,'entry')(log,i,'entry')
            check.update(tick=i+4,profile=r['profile'],base=before[4],entry=after[4],
                         scores=rows[i][2:],base_elapsed_ns=before[1]-before[0],
                         entry_elapsed_ns=after[1]-after[0],original_flag_code=q,
                         original_flag_extra_ticks=k-i)
            updates.append(check)
    require(count==36,'routine coverage')
    return dict(routine=count,changes=updates)


if __name__=='__main__':
    folder,*options=sys.argv[1:]
    result=compare(Path(folder))
    print(result)
    stats.write('loss112_result',result,options)
