"""Count how much lateness the frozen count gate can tolerate. No timing claims."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score198 as s
from score198 import check, c, saved, save, digest, HERE, unpack, project


def budget(n, guaranteed, first):
    check(0<=first<=guaranteed<=n)
    minimum = (4*n+4)//5
    slack = guaranteed-minimum
    return dict(minimum=minimum,late_budget=slack,
                first_required=max(0,first-slack),
                later_required=max(0,guaranteed-first-slack))


def calculate(root):
    check(digest(HERE/'sealed198.json')==s.SEAL)
    check(digest(HERE/'sealed197b.json')==s.p.BASE)
    check(digest(HERE/'score198.json')=='032975f0e14419a87e5216be11d240066f87230638c3b9b39284b5dafd11e31b')
    frozen = c.read('sealed198')['records']
    old = c.read('sealed197b')['records']
    primary = c.read('score198')['counts']
    totals = defaultdict(Counter)
    for i,tag,groups,tape,refs,matched,missing in saved.verified(root):
        if not tag.endswith('/256') or tag.startswith('clean/'):
            continue
        mode = tag.split('/')[0]
        record = f'{mode}/{i}'
        a,b = (unpack({'masks':v},len(refs)) for v in old.pop(record)['columns'])
        arm = frozen.pop(record)['arms']['paired']
        pairs = tuple(project(a,b,arm))
        for at,batch in groups:
            for rank,(pos,_,_) in enumerate(batch):
                q = refs[pos][3]
                cell = totals[f'{mode}/q{q}']
                x,y = pairs[pos]
                hit = x==y==1<<q
                cell.update(n=1,guaranteed=int(hit),first=int(hit and rank==0),
                            only_in_group=int(hit and len(batch)==1))
    check(not frozen and not old and len(totals)==12)
    for key,v in totals.items():
        mode,q = key.split('/')
        reference = primary[mode+'/paired/worst'][q]
        check((v['n'],v['guaranteed'])==(reference['n'],reference['correct']))
        v.update(budget(v['n'],v['guaranteed'],v['first']))
    return dict(observed_delivery=None,forecast=s.SEAL,necessary=totals)


if __name__ == '__main__':
    save('deadline198',calculate(Path(sys.argv[1])),sys.argv[2:])
