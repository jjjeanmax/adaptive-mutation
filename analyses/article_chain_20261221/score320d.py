"""Join the fixed 320D answers with the hidden opening records and archive labels."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture320d as d
from capture320d import cap, check, c, digest, r, p
import score317b as previous

DEST = HERE/'scores320d.json'
SEAL = '7e1b6174a4430ad68391e88b92422e082c39a57bd9d9b610c8cd657ad08260ec'


def add(t, q, y, before, full, positive):
    bit = 1 << q
    t.update(n=1, correct=int(y==bit), excluded=int(not y&bit),
             uncertain=int(y!=bit and bool(y&bit)), changed=int(y!=before),
             gained=int(y==bit and before!=bit), lost=int(y!=bit and before==bit),
             new_errors=int(not y&bit and bool(before&bit)),
             repaired=int(bool(y&bit) and not before&bit),
             n_pos=int(positive), correct_pos=int(positive and y==bit),
             excl_pos=int(positive and not y&bit), same_full=int(y==full))


def run(root):
    check(digest(d.DEST)==SEAL)
    doc = json.loads(d.DEST.read_bytes())
    check(doc['pins']==d.pins())
    prior = json.loads(c.DEST.read_bytes())['results']
    counts = defaultdict(Counter)
    details = defaultdict(Counter)
    opened = Counter()
    refs = previous.old.old.metadata(root)
    for i, (rec, labels, pred) in enumerate(zip(cap.a.ARCH.m.source(root), refs,
                                                 doc['results'], strict=True)):
        windows, _, _, views = labels
        orig = [e for e in rec['events'] if p.direct(e)]
        positions = {e['request_id']:j for j,e in enumerate(orig)}
        check(len(positions)==len(windows)==len(orig))
        after = {e['server_session_after_id']:e for e in orig
                 if e['method']=='POST' and e['path']=='/session' and e['status']==200}
        visible = [e for e in d.masked(rec)['events'] if p.direct(e)]
        check(len(visible)+len(after)==len(orig))
        indexes = [positions[e['request_id']] for e in visible]
        first = set()
        seen = set()
        for k,e in enumerate(visible):
            key = e['server_session_before_id']
            if key in after and key not in seen:
                check(p.stamp(e)>=p.stamp(after[key]))
                first.add(k)
            seen.add(key)
        check(len(first)==len(after)-len(set(after)-seen))
        entries, events, *_ = d.inputs(d.masked(rec),i)
        links = {}
        for variant in pred:
            pairs = list(r.observe(r.evidence(entries,variant), events))
            links[variant] = {k for k,pair in enumerate(pairs) if pair}
            check(links[variant]<=first)
            for k in links[variant]:
                grant, client = pairs[k]
                hidden = after[visible[k]['server_session_before_id']]
                check(grant[:4]==p.support.identity(hidden) and
                      p.stamp(hidden)<p.stamp(visible[k]) and client.received<p.stamp(visible[k]))
            opened[variant] += len(links[variant])
        for start in r.b.START:
            all_rows = c.unpack(prior[start]['archive'][f'{i}/clean'])
            full = [tuple(all_rows[j][x] for x in (0,2,-1)) for j in indexes]
            conditions = {name:c.prev.unpack(col[start]) for name,col in pred.items()}
            check(all(len(x)==len(full) for x in conditions.values()))
            conditions['intact'] = full
            for name in ('client','wrong','late250'):
                check(conditions.pop(name)==conditions['auth'])
            for name,rows in conditions.items():
                affected = {visible[k]['server_session_before_id'] for k in links.get(name,set())}
                for k, (j, row) in enumerate(zip(indexes,rows,strict=True)):
                    old = conditions['auth'][k]
                    if name!='intact' and visible[k]['server_session_before_id'] not in affected:
                        check(row==old)
                    for view, phases in views.items():
                        q = phases[j]
                        pos = windows[j][0]<windows[j][1]
                        for col,method in enumerate(doc['columns']):
                            prefix = f'{start}/{view}/{method}/{name}/'
                            args = (q,row[col],old[col],full[k][col],pos)
                            add(counts[prefix+'all'],*args)
                            add(counts[prefix+str(q)],*args)
                            if k in first:
                                add(counts[prefix+'first'],*args)
                                add(counts[prefix+'first'+str(q)],*args)
                            if method=='widen' and start=='unknown':
                                add(details[prefix+str(i)],*args)
                                if k in links['both']:
                                    add(counts[prefix+'early'],*args)
    check(doc['opened']==opened)
    for key,t in counts.items():
        check(t['n']==t['correct']+t['excluded']+t['uncertain'])
        if key.endswith('/all'):
            check(t['n']==4938)
        if key.endswith('/first'):
            check(t['n']==1149)
    return dict(capture=SEAL,code=digest(Path(__file__)),source=digest(Path(previous.old.old.__file__)),
                scores=counts, by_record=details, confirmed=opened)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.verify_or_write(DEST, run(Path(sys.argv[1])), len(sys.argv)==3))
