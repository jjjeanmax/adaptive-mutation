"""Paired error attribution for the known weak profile. No policy selection."""
from bisect import bisect_left, bisect_right
from collections import Counter
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score109 as s
from score109 import HERE, read, require, sha, stats, p
from verify109 import ordered


def phase_at(ref,cut,end):
    ts,qs=ref
    a=bisect_left(ts,cut)-1
    b=bisect_right(ts,end)-1
    require(0<=a<=b<len(ts),'invalid reference')
    return qs[a],qs[b],b-a


def classify(ref,reply,base,superseded):
    t,end,_,_,q=reply
    before,now,changes=phase_at(ref,t,end)
    if end>=s.STOP or now!=5:
        return None
    outcome='unknown' if q==6 else ('late' if end-t>s.DUE else 'hit') if q==5 else 'wrong'
    tags=[outcome]
    if outcome=='wrong':
        tags += ['from_q'+str(before),'answer_q'+str(q),'transitions_'+str(changes),
                 'correct_at_request' if before==q else 'already_different',
                 'stable_phase' if not changes else 'changed_phase',
                 'clean_same' if q==base[4] else 'clean_other',
                 'overwritten' if superseded else 'visible']
    return tags


def timelines(saved,j,method):
    rows=p.decode(saved[4])
    log,times,_=s.timed([r[:2]+r[2+j] for r in rows])
    return s.old.replay(log,times,method,saved[3][j][method],selector=s.select)


def audit(folder):
    data={}
    for mode in ('ack','barrier'):
        fname=mode+'110_trace'
        require(sha(HERE/(fname+'.json'))==read(mode+'110_result')['trace'],'changed trace')
        data[mode]=read(fname)['runs']
    tables={m:[Counter() for _ in range(4)] for m in p.METHODS}
    for i,(pair,a,b) in enumerate(zip(ordered(folder),data['ack'],data['barrier'],strict=True)):
        require(i==a[0]==b[0],'index')
        for j,row in enumerate(pair):
            if row['profile']!='slower_agent':
                continue
            ref=stats.reference(row)
            for m,table in tables.items():
                control=timelines(a,j,m)
                check=timelines(b,j,m)
                for k,(sample,base) in enumerate(zip(check,control,strict=True)):
                    require(sample[0]==base[0],'request')
                    later=any(entry[1]<=sample[1] for entry in check[k+1:k+3])
                    tags=classify(ref,sample,base,later)
                    if tags:
                        table[k%4].update(['n',*tags])
    for m,table in tables.items():
        failed=read('barrier110_result')['results'][m]['raw']['failed']
        actual=[['slower_agent',5,i*50,c['n'],c['hit'],c['wrong']] for i,c in enumerate(table)
                if c['wrong']*20>c['n'] or c['hit']*5<4*c['n']]
        expected=[r[:3]+r[6:] for r in failed]
        require(actual==expected,'per-offset counts')
    return tables


if __name__=='__main__':
    root,*flags=sys.argv[1:]
    result=audit(Path(root))
    for m,rows in result.items():
        print(m,sum(rows,Counter()))
    stats.write('error110_result',result,flags)
