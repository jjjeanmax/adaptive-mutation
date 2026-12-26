"""Secondary diagnosis of ties, matched ordering and phase-specific ceilings."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score189 as s
from score189 import HERE, check, digest, save

SCORED = 'f1b7ad4e16f2c1a50033e96a2066d0b9b052010b720d2f862e7f0887655e6f56'


def cause(row,control,mask,q):
    check(row[10]==mask or not row[11])
    if mask!=1<<q:
        return 'not_right'
    deadline=min(row[4],row[7],250_000_000,control)
    if row[0]>=deadline:
        return 'before_step'
    if row[1]>=deadline:
        return 'at_entry'
    if row[1]==row[2]:
        return 'tie'
    if row[2]>=deadline:
        return 'sample'
    return 'success' if row[11] else 'missing'


def analyze(root):
    check(digest(HERE/'score189.json')==SCORED)
    scores=s.c.read('score189')['scores']
    summary,order,ceilings=(defaultdict(Counter) for _ in range(3))
    for _,tag,groups,tape,refs,_,_ in s.verified(root):
        offset=0
        for seq,arms in tape:
            side='first' if seq.index(0)<seq.index(4) else 'second'
            for j in range(len(arms[0][0][1])):
                pos='front' if j==0 else 'tail'
                q=refs[offset][3]
                offset+=1
                for k in s.LIVE:
                    row,mask=arms[k][0][1][j],arms[k][2][j]
                    for b in (0,2):
                        limit=arms[b][0][1][j][7]
                        label=tag+'/'+s.NAMES[k]+'/'+s.NAMES[b]
                        reason=cause(row,limit,mask,q)
                        for phase in ('all','q'+str(q)):
                            cell=label+'/'+phase
                            summary[cell].update(n=1)
                            summary[cell][reason]+=1
                            summary[cell+'/'+pos].update(n=1)
                            summary[cell+'/'+pos][reason]+=1
                            order[cell+'/'+side].update(n=1,success=int(reason=='success'))
        check(offset==len(refs))
    for mode in s.c.MODES:
        for size in s.a.SIZES:
            for k in s.LIVE:
                base=f'{mode}/{size}/{s.NAMES[k]}'
                for b in (0,2):
                    for phase in ['all']+[f'q{i}' for i in range(6)]:
                        cell=base+'/'+s.NAMES[b]+'/'+phase
                        actual=scores[base+'/'+phase+('/plain' if b else '')]
                        front,tail=summary[cell+'/front'],summary[cell+'/tail']
                        total=summary[cell]
                        check(total==front+tail and total['success']==actual['primary']
                              and total['n']==actual['n'] and total['not_right']+actual['issue_right']==total['n'])
                        check(sum(order[cell+'/'+side]['success'] for side in ('first','second'))==total['success'])
                        ceilings[cell].update(required=(4*total['n']+4)//5,
                            all_front=front['n']+tail['success'],
                            all_tail=tail['n']+front['success'],
                            all_ties=total['success']+total['tie'])
    return dict(scores=SCORED,time=s.TIME,causes=summary,order=order,ceilings=ceilings)


if __name__=='__main__':
    save('diagnosis189',analyze(Path(sys.argv[1])),sys.argv[2:])
