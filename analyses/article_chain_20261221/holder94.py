"""Optional contract checks against the pinned holder program. No blind observations."""
import hashlib, sys, itertools, subprocess, tempfile, runpy
from pathlib import Path
if not __debug__:
    raise RuntimeError('Assertions required')
here = Path(__file__).resolve().parent
src = subprocess.check_output(['git', '-C',str(here),'show','4a8b725621dfe58ef193b6d53ece312caac79203:analyses/claude_validation/estimator/blind/score8/score8.py'])
assert hashlib.sha256(src).hexdigest()=='9f29846817598a4dbc9d62f6042ea188a888ea96192d6c1abc304f77a3471560'
sys.path.insert(0,str(here))
import test_live92 as sample
import live92 as live
with tempfile.TemporaryDirectory() as d:
    p=Path(d)/'score8.py'
    p.write_bytes(src)
    score=runpy.run_path(str(p))
    def probe(plan, answers, receipts):
        counts=score['read_plan'](plan)
        rows,_=score['read_answers'](answers,live.digest(plan),counts)
        clock,_,records,mismatch,invalid,n=score['derive'](receipts,plan,answers,rows)
        _,found=sample.receiver(clock,rows,live.digest(plan),live.digest(answers))
        assert n==12 and len(records)==len(found)==24 and not mismatch and not invalid
        print('stream',n,len(records))
    r=live.check_sample(probe)
    assert (r['origins'],r['matching_rows'],r['matching_fingerprints']) == (2,12,24)
    print('origins / matches',r['origins'],r['matching_rows'],r['matching_fingerprints'])
C,D=200_000_000,250_000_000
n=m=0
for t in (3*C,3*C+D-1,3*C+D,3*C+D+1):
    for pattern in itertools.product((None,(-2,-1),(-1,1),(0,0),(1,3)), repeat=3):
        got=[(i,max(i*C,t+x[0]),t+x[1]) for i,x in enumerate(pattern,1) if x and t+x[1]>=i*C]
        for calls in itertools.product((0,3,6),repeat=3):
            values=score['consumer_state'](t,got,0,2*C+1,lambda j:calls[j-1])
            poss=set()
            for times in itertools.product(*[set((lo,hi)) for i,lo,hi in got]):
                held=max([j for (j,_,_),at in zip(got,times) if at<=t],default=0)
                poss.add(held)
            outcomes=set()
            stale=set()
            for j in poss:
                out='nothing' if not j else 'expired' if t>=j*C+D else {0:'correct',3:'wrong',6:'ambiguous'}[calls[j-1]]
                outcomes.add(out)
                stale.add(out=='wrong' and j*C<=2*C+1)
            assert values==dict(holders=sorted(poss-{0}), outcomes=sorted(outcomes),stale=[all(stale),any(stale)],uncertain=len(poss)>1), (values,poss)
            n+=1
for offset in [-1,0,1]:
    for l,h in itertools.combinations_with_replacement(range(-2,3),2):
        stop=C+D+offset
        times=range(C+D+l,C+D+h+1)
        good=[v<=C+D and v<stop for v in times]
        assert score['passes']((min(times),max(times)),C,stop)==(all(good),any(good))
        m+=1
print('boundary checks',n,m)
