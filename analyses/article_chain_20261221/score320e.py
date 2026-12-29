"""Evaluate predecessor linkage against isolated keys, opening alone and intact histories."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture320e as e
import score320d as old
from capture320e import cap, check, c, digest, r, d
from score320d import previous, add, p

DEST = HERE/'scores320e.json'
SEAL = 'def9ad5851c8e2c2a68854e0d4cfca567579c26fffbf80030f4b5af2ec6bc4bf'


def run(root):
    check(digest(e.DEST)==SEAL)
    doc = json.loads(e.DEST.read_bytes())
    check(doc['pins']==e.pins() and e.OLD==old.SEAL)
    detached = json.loads(d.DEST.read_bytes())['results']
    benchmark = json.loads(old.DEST.read_bytes())
    intact = json.loads(c.DEST.read_bytes())['results']
    scores = defaultdict(Counter)
    details = defaultdict(Counter)
    refs = previous.old.old.metadata(root)
    for i, (rec, labels, pred, isolated) in enumerate(zip(cap.a.ARCH.m.source(root), refs,
                                        doc['results'], detached, strict=True)):
        windows, _, _, views = labels
        orig = [x for x in rec['events'] if p.direct(x)]
        positions = {x['request_id']:j for j,x in enumerate(orig)}
        check(len(positions)==len(windows)==len(orig))
        after = {x['server_session_after_id'] for x in orig
                 if x['method']=='POST' and x['path']=='/session' and x['status']==200}
        visible = [x for x in d.masked(rec)['events'] if p.direct(x)]
        indexes = [positions[x['request_id']] for x in visible]
        first, seen = set(),set()
        for k,x in enumerate(visible):
            key = x['server_session_before_id']
            if key in after and key not in seen:
                first.add(k)
            seen.add(key)
        for start in r.b.START:
            all_rows = c.unpack(intact[start]['archive'][f'{i}/clean'])
            full = [tuple(all_rows[j][x] for x in (0,2,-1)) for j in indexes]
            base = {v:c.prev.unpack(rows[start]) for v,rows in isolated.items()}
            for name,col in pred.items():
                delay = name.split('/')[1]
                before = base[delay]
                rows = c.prev.unpack(col[start])
                check(len(rows)==len(full))
                if delay in ('wrong','late250'):
                    check(rows==base['auth'])
                    continue
                for view, phases in views.items():
                    prefix = f'{start}/{view}/{name}/'
                    for k, (j, row) in enumerate(zip(indexes,rows,strict=True)):
                        q = phases[j]
                        pos = windows[j][0]<windows[j][1]
                        args = (q,row[1],before[k][1],full[k][1],pos)
                        add(scores[prefix+'all'],*args)
                        add(scores[prefix+str(q)],*args)
                        if k in first:
                            add(scores[prefix+'first'],*args)
                            add(scores[prefix+'first'+str(q)],*args)
                        add(details[prefix+str(i)],*args)
                        add(scores[prefix+'vs_isolated'],q,row[1],base['auth'][k][1],full[k][1],pos)
    for key,t in scores.items():
        start, view, _, delay, part = key.split('/')
        reference = f'{start}/{view}/widen/{delay}/{part}'
        if part=='vs_isolated':
            reference = f'{start}/{view}/widen/auth/all'
        previous_count = benchmark['scores'][reference]
        check(t['n']==previous_count['n']==t['correct']+t['excluded']+t['uncertain'])
        check(t['correct']==previous_count['correct']+t['gained']-t['lost'])
        check(t['excluded']==previous_count['excluded']+t['new_errors']-t['repaired'])
    return dict(capture=SEAL,code=digest(Path(__file__)),source=digest(Path(old.__file__)),
                scores=scores, by_record=details, confirmed=doc['linked'])


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.verify_or_write(DEST, run(Path(sys.argv[1])), len(sys.argv)==3))
