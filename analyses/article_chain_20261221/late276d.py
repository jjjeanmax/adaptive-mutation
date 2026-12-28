"""Post-hoc first observed deadline crossing, without inferring the cause."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys
import live276d as trial
import score276d as scored
from score276d import a,t,HERE,check
from verify272c import labels,archive

DEST=HERE/'late276d.json'
STAGES=('first_block','issued','received','register_start','register_end')


def classify(row,truth,limit):
    if row[-1] or row[-3]!=1<<truth:
        return 'no_correct_singleton'
    if row[5]==row[6]:
        return 'tie'
    if row[-2]!=row[-3]:
        return 'expired'
    cut=min(limit,*row[:4],row[9])
    return next((name for name,time in zip(STAGES,row[4:9],strict=True) if time>=cut),'strict')


def count(root):
    check(a.c.digest(trial.DEST)==scored.LOCK)
    data=archive('276d')
    doc=json.loads(scored.DEST.read_bytes())
    check(doc['seal']==scored.LOCK and doc['scorer']==a.c.digest(Path(scored.__file__)))
    failed={(str(x['i'])+'/'+x['mode'],x['phase']):x for x in doc['errors'] if x['stage']=='strict'}
    refs=list(labels(root))
    prior=scored.limits()
    total=Counter()
    bad=Counter()
    by_phase=defaultdict(Counter)
    details=[]
    check(set(data['runs'])==set(doc['cells']))
    for key,raw in sorted(data['runs'].items()):
        i=int(key.partition('/')[0])
        groups=[Counter() for q in range(6)]
        for row,ref,lim in zip(trial.unpack(raw),refs[i],prior[i],strict=True):
            groups[ref[0]][classify(row,ref[0],lim)]+=1
        for q,(g,v) in enumerate(zip(groups,doc['cells'][key],strict=True)):
            check(sum(g.values())==v['n'] and g['strict']==v['strict'])
            check(g['no_correct_singleton']==v['n']-v['correct'] and g['tie']==v['lost_receipt'])
            check(g['expired']==v['expired'] and sum(g[x] for x in STAGES)==v['late'])
            total.update(g)
            by_phase[q].update(g)
            if (key,q) in failed:
                rule=failed.pop((key,q))
                bad.update(g)
                details.append(dict(group=key,phase=q,counts=g,
                                    shortage=rule['need']-g['strict'],excluded=rule['excluded']))
    check(not failed)
    return dict(records=scored.LOCK,summary=a.c.digest(scored.DEST),
                script=a.c.digest(Path(__file__)),by_phase=by_phase,all=total,
                below_gate=bad,details=details,missing=sum(x['shortage'] for x in details),
                corporate=None,original_delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(DEST,count(Path(sys.argv[1])),len(sys.argv)==3))
