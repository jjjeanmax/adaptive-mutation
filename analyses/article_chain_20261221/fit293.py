"""Only r05 TRAIN. No ordering by role. Export inert integer decision tables."""
from base64 import b64encode, b64decode
from collections import Counter
from fractions import Fraction
from pathlib import Path
import json
import sys
import zlib

import fit291b as old
from fit291b import HERE, a, f, check, pc, verify_or_write
import phase_request_routed_pair as rule

MODEL = HERE/'model293.json'


def samples(folder):
    phase,route,stats = Counter(),Counter(),Counter()
    for mode,kind,options,lane,q in f.visits(folder,'train'):
        states = rule.candidates(options,kind)
        ok = {(s[lane],s[1-lane]) for s in states if s[lane] is not None}
        check(ok)
        for x,y in ok:
            phase[x+(pc.EMPTY if y is None else y),q] += Fraction(1,len(ok))
        both = [(x,y) for x,y in ok if y is not None]
        if both:
            stats['route']+=1
            for x,y in both:
                route[x+y,1]+=Fraction(1,2*len(both))
                route[y+x,0]+=Fraction(1,2*len(both))
        stats['phase']+=1
        stats[mode]+=1
    check(sum(phase.values())==stats['phase'] and sum(route.values())==stats['route'])
    return phase,route,stats


def fit(folder):
    import sklearn
    from sklearn.ensemble import ExtraTreesClassifier
    import numpy as np
    phase,route,seen = samples(folder)
    result = dict(training=seen,sklearn=sklearn.__version__,forests={})
    for name,group,dim in (('phase',phase,6),('route',route,2)):
        x,y,w = zip(*[(x,q,float(w)) for (x,q),w in sorted(group.items())],strict=True)
        model = ExtraTreesClassifier(n_estimators=pc.TREES,max_depth=14,min_samples_leaf=4,
                                     random_state=291,bootstrap=False,n_jobs=1,max_features='sqrt')
        model.fit(np.array(x),y,sample_weight=w)
        check(list(model.classes_)==list(range(dim)))
        tables = [old.export(t.tree_) for t in model.estimators_]
        ux = sorted(set(x))
        for fitted,tab in zip(model.estimators_,tables,strict=True):
            predict = pc.tree(tab,dim,len(x[0]))
            for path,ref in zip(ux,fitted.predict_proba(ux),strict=True):
                check(max(abs(v/pc.SCALE-r) for v,r in zip(predict(path),ref,strict=True))<4e-6)
        raw = a.pack(tables).encode()
        result['forests'][name] = dict(rows=len(group),nodes=sum(map(len,tables)),
                                       digest=a.pin(raw),data=b64encode(zlib.compress(raw,9)).decode())
        print(name,len(group),len(raw),flush=True)
    return result


def load():
    obj = json.loads(MODEL.read_bytes())
    tables = []
    for name in ('phase','route'):
        f = obj['forests'][name]
        raw = zlib.decompress(b64decode(f['data'], validate=True))
        check(a.pin(raw)==f['digest'])
        tables.append(json.loads(raw))
    return rule.RoutedPair(*tables)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(verify_or_write(MODEL,fit(Path(sys.argv[1])),bool(sys.argv[2:])))
