"""Reproduce the 222 tree and refit with independently checked ordinary work."""
from base64 import b64encode,b64decode
from collections import Counter
import json
from pathlib import Path
import sys
from unittest.mock import patch
import zlib

import fit222 as h
import test_control246 as numeric
from fit222 import HERE, a, check, verify_or_write, MODEL as PREVIOUS
from phase_request_handler_history import signature, WIDTH, HandlerPhase
from phase_request_two_lines import apply

OUT = HERE/'model247.json'
BASE = '38eb9261b2355fc1308324cdf7a02bf52f41d0397379683062ada9e808e4a620'


def pack(vectors):
    keys = sorted(set(vectors))
    check(all(len(x)==WIDTH for x in keys))
    raw = bytes(n+1 for x in keys for n in x)
    return [len(keys),a.pin(raw),b64encode(zlib.compress(raw,9)).decode('ascii')]


def unpack(entry):
    size,digest,code = entry
    data = zlib.decompress(b64decode(code,validate=True))
    check(len(data)==size*WIDTH and a.pin(data)==digest)
    it = iter(n-1 for n in data)
    vectors = frozenset(zip(*[it]*WIDTH,strict=True))
    check(len(vectors)==size)
    return vectors


def routine():
    """Re-execute 246. Include only the scored readings, never a registration."""
    q = numeric.q
    original = q.prediction
    cases = []
    def observe(base,scope,at,calls,events,tables,conflict):
        call, = calls
        check(call.method=='GET' and call.kind==q.CATALOG and at>base.last)
        cases.append(signature(base.past,call.method,call.service,call.kind))
        return original(base,scope,at,calls,events,tables,conflict)
    model = q.cap.local.h.model()
    db = q.database()
    try:
        with patch.object(q,'prediction',observe):
            for route in numeric.product(range(3),repeat=5):
                q.trial(db,model,{},'complete',route,q.PERM[0])
            check(len(cases)==1215)
            first = list(cases)
            cases.clear()
            check(numeric.cycles()['n']==600)
    finally:
        db.close()
    late = []
    offset = 0
    for previous,length,width in numeric.product(range(1,9),range(1,6),range(1,4)):
        offset += previous*length+5
        late.extend(cases[offset-5:offset])
    check(offset==len(cases) and len(late)==600)
    return first,late


def develop(folder):
    import sklearn
    model = json.loads(PREVIOUS.read_bytes())
    check(sklearn.__version__==model['sklearn'])
    phase,owner,lookup = h.samples(folder)
    check(h.previous.fit(phase,6)==model['phase'])
    check(h.previous.fit(owner,2)==model['owner'] and lookup==model['lookup'])
    prior = pack(x for x,q in phase)
    check(len(unpack(prior))==30705)
    first,late = routine()
    check(not unpack(prior).intersection(late))
    phase.update((x,0) for x in first+late)
    new = h.previous.fit(phase,6)
    # No class prior, owner model or threshold is selected on evaluation data.
    predictors = [HandlerPhase(dict(model,phase=tree)) for tree in (model['phase'],new)]
    validation = {}
    for mode,kind,options,lane,label in h.visits(folder,'validation'):
        row = validation.setdefault(mode,[[[0,0,0] for _ in range(6)] for _ in predictors])
        for predictor,cells in zip(predictors,row,strict=True):
            mask = apply(predictor.evidence(options,kind),model['threshold'])
            result = cells[label]
            result[0]+=1
            result[1]+=int(mask==1<<label)
            result[2]+=int(not mask&(1<<label))
    check(set(validation)==set(h.MODES))
    check(sum(v[0] for rows in validation.values() for v in rows[0])==model['calibration']['n'])
    return dict(pretrained=a.c.digest(PREVIOUS),fit=a.c.digest(Path(__file__)),
                plan=a.c.digest(HERE/'PLAN247.md'),threshold=model['threshold'],
                sklearn=sklearn.__version__,phase=new,prior=prior,
                added=pack(first+late),counts=[len(first),len(late)],
                validation=validation,delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(OUT,develop(Path(sys.argv[1])),len(sys.argv)==3))
