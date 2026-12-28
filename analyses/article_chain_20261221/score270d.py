"""Paired 270D validation using the locked 270B evaluator and revised read offsets."""
from collections import Counter, defaultdict
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import sys
from unittest.mock import patch

import live270d as trial
import score270b as prior
import stages268
import verify270b as sql
from score270b import HERE, a, check, t, reference, run

DEST = HERE/'score270d.json'
LOCK = '6b766c14c40c17943a9db4ae0f10ce23c7a4f67207b5aed9b4263fce3dd63f9f'


def boundary(attempt, new):
    check(new and attempt >= 1)
    return (attempt-1)*128 if attempt <= 5 else (attempt-2)*512


def evaluator():
    # Keep the original module intact, including its traversal of earlier clocks.
    spec = spec_from_file_location('paired270d', prior.__file__)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    module.prior, module.trial, module.LOCK = prior, trial, LOCK
    return module


def missed(module, result, refs):
    failed = {(r['i'],k,r['q']) for k,z in result['new_telemetry'].items()
              for r in z['shortfall']}
    late = defaultdict(Counter)
    for i,mode,size,rows,old,limits in module.batches():
        k = f'{mode}/{size}'
        for r,b,p,v in zip(rows,old,limits,refs[i],strict=True):
            q = v[3]
            if (i,k,q) not in failed or r[-4]!=1<<q or module.evaluate(r,b,p,q)['strict']:
                continue
            cut = min(*r[:4],r[7],p,run.LIMIT)
            counts = late[k]
            counts.update(n=1,available=int(max(r[5],r[8])<cut),
                          read=int(r[-1] and r[8]<r[12]<cut),sent=int(r[11]<cut))
            counts[f'attempt_{r[16]}'] += 1
    return late


def score(root):
    current = evaluator()
    with patch.object(stages268,'boundary',boundary):
        result = current.score(root)
    refs = [reference(rec) for rec in a.ARCH.m.source(root)]
    result.update(wrapper=a.c.digest(Path(__file__)),
                  late_in_failed_cells=dict(previous=missed(prior,json.loads(prior.DEST.read_bytes()),refs),
                                            current=missed(current,result,refs)))
    return result


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    root = Path(sys.argv[1])
    print(t.verify_or_write(DEST,score(root),len(sys.argv)==3))
    with patch.object(sql,'SERIES',sql.SERIES+('270d',)):
        sql.audit(root)
