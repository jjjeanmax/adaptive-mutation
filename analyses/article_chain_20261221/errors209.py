"""Post hoc error audit. Group source and timing ascertained after prediction."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score209 as s
from score209 import check, live, t, p, v, digest, HERE, old

SCORE = '9505d73be5f7aa146f3e2980bab49a87eec41f7bbbee3bfb0395dbb3e75bc7b9'


def audit(root):
    check(digest(HERE/'live209.json')==s.PIN and digest(HERE/'score209.json')==SCORE)
    records = p.c.read('live209')['records']
    expected = p.c.read('score209')['counts']
    frozen = p.c.read('sealed206')['jobs']
    validation = p.c.read('sealed209')['records']
    counts = defaultdict(Counter)
    changes = defaultdict(Counter)
    seq = 0
    for i,rec in enumerate(v.p.archives.m.source(root)):
        groups = p.source(rec)[1]
        refs = old.prior.b.reference(rec)
        first = old.prior.b.firsts(rec,refs)
        for mode in v.MODES:
            key = f'{mode}/{i}/pair'
            forecast = old.predictions(frozen[key],len(refs))
            row = records.pop(key)
            chosen,w,clock = s.join(row,groups,seq,forecast,validation[key]['prepared'])
            seq += 1
            for (_,batch),data in zip(groups,t.unpack(row['trace']),strict=True):
                branch = 'fast' if data[-1] else 'fallback'
                for j,_,_ in batch:
                    ref = refs[j]
                    q = ref[3]
                    target = 1<<q
                    orig = chosen['parallel'][j]
                    new = chosen['early'][j]
                    if not new&target or not orig&target:
                        changes[mode]['both' if not (new|orig)&target else
                                      'gained_error' if orig&target else 'lost_error'] += 1
                    for slot,name in (('parallel','original'),('early','prepared')):
                        ok,strict,ctrl = w[slot][j]
                        hit = chosen[slot][j]==target
                        error = not chosen[slot][j]&target
                        tags = ('all',branch,'boundary' if ref[5] else 'inside',
                                'first' if j in first else 'other',f'q{q}')
                        for tag in tags:
                            d = counts[mode+'/'+name+'/'+tag]
                            d.update(n=1,selected=int(ok),correct=int(hit and strict),excluded=int(error),
                                     before_control=int(strict and ctrl and hit),
                                     excluded_strict=int(strict and error),
                                     excluded_before_control=int(strict and ctrl and error))
                            if error:
                                check(chosen[slot][j].bit_count()==1)
                                d[f'{q}->{chosen[slot][j].bit_length()-1}'] += 1
    for tag,a in expected.items():
        d = counts[tag+'/all']
        check(all(d[k]==a['all'][k] for k in ('n','selected','correct','excluded')))
        check(d['before_control']==a['all']['strict'])
    check(not records)
    return dict(capture=s.PIN,score=SCORE,counts=counts,changes=changes)


if __name__=='__main__':
    t.save('errors209',audit(Path(sys.argv[1])),sys.argv[2:])
