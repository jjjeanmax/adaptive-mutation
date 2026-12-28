"""Retrospective paired comparison. Include 272C bounds on both clocks."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import score273b as source
from score273b import a, check, t, HERE

DEST = HERE/'compare273b.json'


def compare(root):
    base = json.loads(source.DEST.read_bytes())
    refs = [source.previous.reference(r) for r in a.ARCH.m.source(root)]
    bounds = source.evaluator_base()
    out = defaultdict(Counter)
    details = {}
    for i,mode,size,rows,before,limits in source.batches():
        key = f'{mode}/{size}'
        first = bounds.groups(refs[i])[1]
        cells = [Counter() for q in range(6)]
        for j,(r,b,p,v) in enumerate(zip(rows,before,limits,refs[i],strict=True)):
            q = v[3]
            check(r[-4]==b[-4])
            now = bounds.evaluate(r,b,p,q)
            old = bounds.evaluate(b,r,p,q)
            # Earlier controls already enter p. The reverse comparison must
            # also include today's four controls in its common window.
            reverse = bounds.evaluate(b,r,min(p,*r[:4]),q)
            check(now['shared_old']==reverse['shared_now'] and now['shared_now']==reverse['shared_old'])
            part = cells[q]
            part.update(n=1,new=now['strict'],old=old['strict'],first=int(j in first),
                        new_first=now['strict']*int(j in first),old_first=old['strict']*int(j in first),
                        corrected=int(now['strict'] and not old['strict']),
                        lost=int(old['strict'] and not now['strict']),
                        old_excluded=old['excluded'],old_used=old['accepted_excluded'],
                        new_excluded=now['excluded'],new_used=now['accepted_excluded'])
        for part in cells:
            out[key].update(part)
        if all(cells):
            for name in ('new','old'):
                out[key][name+'_pass']+=int(all(5*c[name]>=4*c['n'] and 20*max(c[name+'_excluded'],c[name+'_used'])<=c['n'] for c in cells))
            details[f'{i}/{key}']=cells
    for k,c in out.items():
        check(c['n']==6088 and c['first']==93 and c['old']+c['corrected']-c['lost']==c['new'])
        check(c['new']==base['calls'][k]['all']['strict'] and c['new_first']==base['calls'][k]['first']['strict'])
        check(c['new_pass']==base['full_pass'][k]['strict'])
    return dict(paired=out,full=details,inputs=[source.previous.LOCK,source.continued.LOCK,source.LOCK],
                scorer=a.c.digest(Path(__file__)),corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(DEST,compare(Path(sys.argv[1])),len(sys.argv)==3))
