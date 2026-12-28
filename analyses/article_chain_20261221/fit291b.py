"""Train only on the r05 development partition. Export inert integer tables."""
from base64 import b64encode, b64decode
from collections import Counter
from fractions import Fraction
from math import floor
from pathlib import Path
import json
import sys
import zlib

import fit222 as f
from fit222 import a, check, HERE, verify_or_write
import phase_request_competing as pc

MODEL = HERE/'model291b.json'


def samples(folder):
    groups = [Counter(), Counter()]
    seen = Counter()
    for mode,kind,options,_,q in f.visits(folder,'train'):
        pairs = pc.canonical(options)
        check(pairs)
        seen[mode] += 1
        for pair in pairs:
            for joint,group in enumerate(groups):
                paths = pc.inputs(pair,joint)
                w = Fraction(1,len(paths)*len(pairs))
                for x in paths:
                    group[x,q] += w
    check(all(sum(table.values())==seen.total() for table in groups))
    return groups,seen


def export(tr):
    out = []
    for i,feature in enumerate(tr.feature):
        if feature < 0:
            row = tr.value[i][0]
            vals = [round(float(z)*pc.SCALE/float(sum(row))) for z in row]
            vals[vals.index(max(vals))] += pc.SCALE-sum(vals)
            out.append([-1,*vals])
        else:
            out.append([int(feature),2*floor(tr.threshold[i]),
                        int(tr.children_left[i]),int(tr.children_right[i])])
    return out


def fit(folder):
    import sklearn
    from sklearn.ensemble import ExtraTreesClassifier
    import numpy as np
    groups,seen = samples(folder)
    result = dict(training=seen, sklearn=sklearn.__version__, forests={})
    for joint,group in enumerate(groups):
        x,y,w = zip(*[(x,q,float(w)) for (x,q),w in sorted(group.items())])
        model = ExtraTreesClassifier(n_estimators=pc.TREES,max_depth=14,min_samples_leaf=4,
                                     random_state=291,bootstrap=False,n_jobs=1,max_features='sqrt')
        model.fit(np.array(x),y,sample_weight=w)
        check(list(model.classes_)==list(range(6)))
        tables = [export(t.tree_) for t in model.estimators_]
        # Independent check on every training input after integer export.
        ux = sorted(set(x))
        for fitted,tab in zip(model.estimators_,tables,strict=True):
            predict = pc.tree(tab,6,len(x[0]))
            for path,ref in zip(ux,fitted.predict_proba(ux),strict=True):
                check(max(abs(v/pc.SCALE-r) for v,r in zip(predict(path),ref,strict=True))<4e-6)
        name = ('single','joint')[joint]
        raw = a.pack(tables).encode()
        result['forests'][name] = dict(rows=len(group),nodes=sum(map(len,tables)),
                                       digest=a.pin(raw),data=b64encode(zlib.compress(raw,9)).decode())
        print(name,len(group),len(raw),flush=True)
    return result


def load():
    obj = json.loads(MODEL.read_bytes())
    for name in ('single','joint'):
        f = obj['forests'][name]
        raw = zlib.decompress(b64decode(f['data'], validate=True))
        check(a.pin(raw)==f['digest'])
        yield pc.CompetingPhase(json.loads(raw),name=='joint')


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(verify_or_write(MODEL,fit(Path(sys.argv[1])),bool(sys.argv[2:])))
