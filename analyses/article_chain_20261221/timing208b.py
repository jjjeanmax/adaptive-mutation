"""Retrospective timing bounds. Preserve the preregistered primary score separately."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score208b as s
from score208b import v, t, p, digest, check, HERE, LIMIT, CAPTURE

SCORE = '4c9e626cd8fd6b4e97fd4bb3a00a77e8aace4e837e1a08f0d419736289f215d9'


def timing(root):
    check(digest(HERE/'live208b.json')==CAPTURE and digest(HERE/'score208b.json')==SCORE)
    rows = p.c.read('live208b')['records']
    results = p.c.read('score208b')['counts']
    window = defaultdict(Counter)
    job = 0
    for i,rec in enumerate(v.p.archives.m.source(root)):
        groups = p.source(rec)[1]
        for mode in v.MODES:
            for size,case in s.u.CONDITIONS:
                row = rows.pop(f'{mode}/{i}/{case}/{size}')
                for g,((_,batch),record) in enumerate(zip(groups,t.unpack(row['trace']),strict=True)):
                    table = s.reconstruct(record,job,g)
                    use0 = table['control'][2]
                    n = len(batch)
                    for arm in ('early','parallel'):
                        ready,chosen,first,end,ok,issued,sampled = table[arm]
                        check(first<LIMIT)
                        d = window[f'{mode}/{case}/{size}/{arm}']
                        d.update(n=n,ready_before_use=n*(ready<first),
                                 issued_before_control_use=n*(issued<use0),
                                 issued_before_ready=n*(issued<ready),
                                 obtained=n*ok,obtained_and_tied=n*(ok and chosen==first),
                                 obtained_before_control=n*(ok and chosen<use0),
                                 sampled_before_use=n*(ok and sampled<first))
                job += 1
    check(not rows and job==96 and set(window)==set(results))
    for k,d in window.items():
        old = results[k]['all']
        check(old['n']==d['n'] and old['selected']==d['obtained'] and
              old['late_correct']<=d['obtained_and_tied'] and
              old['strict']<=d['obtained_before_control']<=d['issued_before_control_use'])
        d['correct_tied'] = old['late_correct']
    return dict(capture=CAPTURE,score=SCORE,counts=window)


if __name__=='__main__':
    t.save('timing208b',timing(Path(sys.argv[1])),sys.argv[2:])
