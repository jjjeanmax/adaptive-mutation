"""Regression audit. Compare supports only, with no phase annotations."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture260c as run
from capture260c import a, check, HERE, verify_or_write, old
from phase_request_continuation_set import ContinuationArrival
from score260c import LOCK

DEST = HERE/'audit260d.json'


def audit(root):
    check(a.c.digest(run.DEST)==LOCK)
    saved = json.loads(run.DEST.read_bytes())
    original = json.loads(old.DEST.read_bytes())
    check(saved['pins']==run.pins() and saved['arms']==list(run.ARMS))
    tree = run.CompletionModel(json.loads(run.p.f.MODEL.read_bytes()))
    counts = defaultdict(Counter)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in run.MODES:
            key = f'{i}/{mode}'
            rows = run.unpack(saved['records'].pop(key))
            control = old.unpack(original['records'].pop(key))
            obs = [(ContinuationArrival(tree,recover=flag),{}) for flag in (False,True)]
            stream = old.inputs(rec,i,mode)
            for x,y in zip(rows,control,strict=True):
                at,call,receipts,notice,change = next(stream)
                for k,(observer,proofs) in enumerate(obs):
                    out = observer.begin(at,call,receipts,notice=notice,change=change,
                                         proof=proofs.get(call.before))
                    check(not observer.broken and out.current==x[2*k])
                    previous = x[2*k+1]
                    check(previous&out.safe==previous)
                    if not k or mode=='clean':
                        check(y[1]&out.safe==y[1])
                        if mode=='clean':
                            check(y[1]==out.safe)
                    counts[mode+'/'+run.ARMS[2*k+1]].update(
                        n=1,wider=int(out.safe!=previous),
                        lost_single=int(previous.bit_count()==1 and out.safe!=previous))
                result,witness = next(stream)
                for observer,proofs in obs:
                    got = observer.close(result,witness)
                    check(not observer.broken)
                    if call.before!=result.after:
                        proofs.pop(call.before,None)
                        proofs[result.after] = got
            check(next(stream,None) is None)
    check(not saved['records'] and not original['records'])
    check(len(counts)==4 and all(c['n']==6088 for c in counts.values()))
    return dict(counts=counts,seal=LOCK,script=a.c.digest(Path(__file__)),
                model=a.c.digest(a.LAB/'phase_request_continuation_set.py'))


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = audit(Path(sys.argv[1]))
    print(verify_or_write(DEST,result,len(sys.argv)==3))
    print(result['counts'])
