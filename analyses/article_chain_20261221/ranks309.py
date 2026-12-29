"""Post hoc limits for scalar thresholds and pair scoring. No new threshold is fitted."""
from collections import Counter
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture309 as c
from match309 import matched
from score309 import pairing


def bounds(pred):
    groups = Counter(pred)
    pos = sum(t for _,t in pred)
    neg = len(pred)-pos
    if not pos or not neg:
        return {'positive':pos,'control':neg}
    hit = fp = maximum = auc2 = 0
    minimum = neg
    for p in sorted({p for p,t in pred},reverse=True):
        a,b = groups[p,1],groups[p,0]
        auc2 += a*(2*(neg-fp)-b)
        hit += a
        fp += b
        if fp*20<=neg:
            maximum = hit
        if hit*5>=4*pos:
            minimum = min(minimum,fp)
    c.must((hit,fp)==(pos,neg))
    return dict(positive=pos,controls=neg,max_hits_at_5pct=maximum,
                min_false_at_80pct=minimum,auc=auc2/(2*pos*neg))


def diagnosis(root,name):
    scores = json.loads((c.HERE/('scores309_'+name+'.json')).read_bytes())
    rows,stats = matched(root,name)
    c.must(scores['counts']==stats)
    dev = c.NAMES[0]==name
    if dev:
        models = c.get_models()[:4]
        rows = [(*r[:4],[m.predict(r[4]) for m in models],*r[5:]) for r in rows
                if r[0][0][0] in 'cdef']
    all_ix = list(range(len(rows)))
    pairs = pairing(rows,True)
    cases = {'all':all_ix,'same_body':[z for pair in pairs for z in pair]}
    table = scores['calibration' if dev else 'score']
    comp = {}
    for j,key in enumerate(c.ARMS[:len(rows[0][4])]):
        parts = {}
        for case,indices in cases.items():
            observations = [(rows[i][4][j][0],rows[i][5]) for i in indices]
            parts[case] = bounds(observations)
        p = table[key]
        c.must(p['text']['n']==len(pairs))
        # Count independent of the grouping logic used to tally pair correctness.
        pos_alarm = {i for i in all_ix if rows[i][5] and rows[i][4][j][1]}
        neg_alarm = {i for i in all_ix if not rows[i][5] and rows[i][4][j][1]}
        c.must(len(pos_alarm)==p['tp'] and len(neg_alarm)==p['fp'])
        c.must(sum(i not in neg_alarm and l in pos_alarm for i,l in pairs)==p['text'].get('correct',0))
        c.must(sum(i in neg_alarm and l not in pos_alarm for i,l in pairs)==p['text'].get('reverse',0))
        comp[key] = parts
    return dict(calibration_only=dev,comparison=comp,source=scores['seal'])


if __name__=='__main__':
    name = sys.argv[2]
    d = diagnosis(Path(sys.argv[1]),name)
    f = c.HERE/('ranks309_'+name+'.json')
    b = (json.dumps(d,sort_keys=True,indent=2)+'\n').encode()
    if not f.exists():
        with f.open('xb') as out:
            out.write(b)
    c.must(f.read_bytes()==b)
    print(name,d['comparison']['full'])
