"""Evaluate the predeclared two-interpretation union, without refitting or feedback."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score320e as e
from score320e import cap, check, c, digest, r, d, previous, add, p

DEST = HERE/'scores320f.json'


def run(root):
    check(digest(e.e.DEST)==e.SEAL)
    doc = json.loads(e.e.DEST.read_bytes())
    check(doc['pins']==e.e.pins())
    prior = json.loads(e.DEST.read_bytes())['scores']
    scores, by_record, pairs = (defaultdict(Counter) for _ in range(3))
    refs = previous.old.old.metadata(root)
    for i, (rec, labels, pred) in enumerate(zip(cap.a.ARCH.m.source(root), refs,
                                        doc['results'], strict=True)):
        windows, edges, _, views = labels
        orig = [x for x in rec['events'] if p.direct(x)]
        positions = {x['request_id']:j for j,x in enumerate(orig)}
        check(len(positions)==len(windows)==len(orig))
        ix = [positions[x['request_id']] for x in d.masked(rec)['events'] if p.direct(x)]
        for start in r.b.START:
            for delay in ('both','late25','late100','late250','wrong'):
                strict, ties = ([v[1] for v in c.prev.unpack(pred[f'{o}/{delay}'][start])]
                                for o in ('strict','ties'))
                union = [x|y for x,y in zip(strict,ties,strict=True)]
                if delay in ('late250','wrong'):
                    check(strict==ties)
                for view, phases in views.items():
                    key = f'{start}/{view}/{delay}/'
                    for k,j in enumerate(ix):
                        q = phases[j]
                        args = (q,union[k],strict[k],ties[k],windows[j][0]<windows[j][1])
                        for cat in ('all',str(q)):
                            add(scores[key+cat],*args)
                            add(by_record[key+str(i)+'/'+cat],*args)
                    for name,rows in zip(('strict','ties','union'),(strict,ties,union),strict=True):
                        emitted = dict(zip(ix,rows,strict=True))
                        for q,x,y,_ in edges:
                            if x not in emitted or y not in emitted:
                                continue
                            good = emitted[x]==1 and emitted[y]==1<<q
                            positive = all(windows[j][0]<windows[j][1] for j in (x,y))
                            pairs[key+name].update(n=1, correct=int(good), n3=int(q==3),
                                                   both3=int(q==3 and good),
                                                   pos3=int(q==3 and positive),
                                                   posgood3=int(q==3 and good and positive),
                                                   relabelled=int((phases[x],phases[y])!=(0,q)))
    for key,t in scores.items():
        start,view,delay,cat = key.split('/')
        check(t['n']==t['correct']+t['uncertain']+t['excluded'])
        check(not t['gained'] and not t['new_errors'])
        if delay not in ('late250','wrong'):
            for order in ('strict','ties'):
                orig = prior[f'{start}/{view}/{order}/{delay}/{cat}']
                check(t['n']==orig['n'] and t['correct']<=orig['correct']
                      and t['excluded']<=orig['excluded'])
    return dict(capture=e.SEAL,code=digest(Path(__file__)),reference=digest(Path(e.__file__)),
                plan=digest(HERE/'PLAN320F.md'),scores=scores,by_record=by_record,pairs=pairs)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.verify_or_write(DEST, run(Path(sys.argv[1])), len(sys.argv)==3))
