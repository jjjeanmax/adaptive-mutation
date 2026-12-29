"""Independent arithmetic checks of sealed records. No model or reference loader."""
import base64
from collections import Counter,defaultdict
from fractions import Fraction as F
import hashlib
import json
from pathlib import Path
import zlib

ROOT = Path(__file__).parent
PINS = {"301":"112bc909066041d915bc692170301ed1bed3a5d0bde6ed18f04e3907d012bb0e",
        "301c":"1fee92e4ee19716e10dd5fbde80e5b42f8b8c8273db57b3ed4c27f1bb1bdd44c"}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read(seq):
    raw = (ROOT/f"forecasts{seq}.json").read_bytes()
    scores = json.loads((ROOT/f"scores{seq}.json").read_bytes())
    assert digest(raw) == PINS[seq] == scores['capture']
    assert digest((ROOT/f"score{seq}.py").read_bytes()) == scores['program']
    doc = json.loads(raw)
    arms = scores['arms']
    assert doc['arms'] == arms
    counts,signals,base = Counter(),Counter(),{}
    for k,(n,blob,signature) in doc["archive"].items():
        stream = zlib.decompress(base64.b64decode(blob,validate=True))
        w = len(arms)+1
        assert digest(stream)==signature and len(stream)==n*w
        base[k] = stream[::w]
        signals.update(stream[-1::-w])
        for j,name in enumerate(arms):
            counts[name] += sum(a!=b for a,b in zip(base[k],stream[j::w],strict=True))
    assert len(base)==588 and sum(signals.values())==298312
    for j,name in enumerate(arms):
        assert counts[name]==scores['total']['primary'][name]['changed']
        for view in ('primary','ordered'):
            passed = Counter()
            for tag,six in scores['archive'].items():
                rec,mode = tag.split('/',1)
                mode,which = mode.rsplit('/',1)
                if which!=view:
                    continue
                assert len(six[j])==6
                passed[mode] += all(5*c>=4*n and 20*e<=n for n,c,e,_ in six[j])
            assert len(passed)==49
            assert sum(v==4 for v in passed.values())==scores['successes'][view][name]
    if seq=='301c':
        assert signals == {0:298312}
    totals = defaultdict(Counter)
    last = Counter()
    for cohort,meta,rows,end in doc['control']:
        if cohort=='paired':
            last[tuple(end)+(rows[-1][-1],)] += 1
        for row in rows:
            assert len(row)==w
            for name,m in zip(arms,row[:-1],strict=True):
                totals[cohort,name].update(n=1,correct=m==1,excluded=m%2==0)
    for (cohort,name),expected in totals.items():
        cell = scores['control'][cohort][name]
        assert all(cell[k]==n for k,n in expected.items())
    # One shared atom, masses from stored overlaps. No other atoms
    # consume the type I budget. Recheck the single-atom premise below.
    if seq=='301':
        assert sum(last.values())==900
        for i,m,n in ((4,28,47),(5,18,32),(10,23,40),(11,21,32)):
            k = f'{i}/clean'
            assert scores['archive'][k+'/primary'][0][3][0]==n
            cell = scores['limits'][k]['paired']['full']
            assert (cell['shared'],cell['shared0'])==(m,225)
            assert min(last.values())==225 and len(last)==4
            # 225 controls shared and each distinct atom occurs 225 times.
            prob = min(1,F(sum(last.values()),20*cell['shared0']))
            assert F(cell['power']) == (n-m+m*prob)/n
            print(k,n,m,prob,cell['power'])
    return base


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert read('301')==read('301c')
    records = json.loads((ROOT/'weaker301.json').read_bytes())['results']
    total = sum((Counter(r) for r in records.values()),Counter())
    assert [total[k] for k in ('runs','n','unresolved','dual_key','OHJ','OCHJ','OCHJ/q0','HJ')]==[
        324,223162,2432,0,0,4139,4139,11858]
    runs = json.loads((ROOT/'connector301.json').read_bytes())
    assert sorted(t['number'] for t in runs)==list(range(93,99))
    assert all(t['history']==0 and t['artifacts']==0 for t in runs)
    print("Both captures, control counts, aggregate gates, shared atoms and cross-checks OK")
