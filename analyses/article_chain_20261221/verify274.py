"""Cross-check every mask and first/pair count against the primary archive."""
from collections import Counter
import json
from pathlib import Path
import sys

import capture274 as first
import capture274c as middle
import capture274d as last
import score267b as scoring
from capture274 import HERE,check,a,verify_or_write

DEST=HERE/'verify274.json'


def verify(root):
    checks=Counter()
    refs=list(map(scoring.reference,a.ARCH.m.source(root)))
    pairs=[scoring.groups(r) for r in refs]
    for version,m,parent in (('274',first,first.previous),('274c',middle,first),('274d',last,middle)):
        saved=json.loads(m.DEST.read_bytes())
        baseline=json.loads(parent.DEST.read_bytes())
        scores=json.loads((HERE/f'score{version}.json').read_bytes())
        check(saved['pins']==m.pins() and scores['seal']==a.c.digest(m.DEST))
        for mode in m.base.MODES:
            hit=Counter()
            for i,group in enumerate(refs):
                key=f'{i}/{mode}'
                rows=m.unpack(saved['records'][key],baseline['records'][key])
                required=[1<<r[3] for r in group]
                matched,initial=pairs[i]
                for j,(row,x) in enumerate(zip(rows,required,strict=True)):
                    checks[version]+=1
                    if m is last:
                        checks['supported']+=int(bool(row.evidence&1))
                    if m is middle and row.original!=row.prior:
                        checks['earlier_changes']+=1
                        checks['recovered_q3']+=int(row.confirmed==row.original==x==8)
                    for k,v in enumerate(row[:-1]):
                        if v==x:
                            hit[k,'single']+=1
                            if j in initial:
                                hit[k,'first']+=1
                        if v&x==0:
                            hit[k,'excluded']+=1
                for _,j,l,_ in matched:
                    for k,v in enumerate(rows[j][:-1]):
                        if v==required[j] and rows[l][k]==required[l]:
                            hit[k,'pair']+=1
            for k,name in enumerate(m.NAMES):
                measured=scores['measures'][mode]
                check(hit[k,'single']==measured['all/'+name]['correct'])
                check(hit[k,'first']==measured['first/'+name]['correct'])
                check(hit[k,'excluded']==measured['all/'+name]['excluded'])
                check(hit[k,'pair']==measured['pairs/'+name]['correct'])
    check(all(checks[k]==6088*49 for k in ('274','274c','274d')))
    return dict(observed=checks,program=a.c.digest(Path(__file__)),corporate=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,verify(Path(sys.argv[1])),len(sys.argv)==3))
