"""Full deterministic equivalence check against the frozen 330 trace."""
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture330 as run
from live330t import PIN, cap, check, digest
from phase_request_deferred_union import DeferredUnion


def worker(job):
    # Reuse the frozen capture protocol. Each worker is a separate process.
    original = run.DenialUnion
    try:
        run.DenialUnion = DeferredUnion
        return run.work(job)
    finally:
        run.DenialUnion = original


def audit(root):
    check(digest(run.DEST)==PIN)
    cap.audit.provenance(root)
    frozen = json.loads(run.DEST.read_bytes())
    check(frozen['pins']==run.pins() and frozen['lags']==list(run.LAGS))
    unseen = frozen['runs']
    check(len(unseen)==938)
    with ProcessPoolExecutor(max_workers=4) as pool:
        for part in pool.map(worker,[(i,root) for i in cap.FULL]):
            for name,rows in part.items():
                check([list(r) for r in rows]==unseen.pop(name))
    check(not unseen and digest(run.DEST)==PIN)
    print('equal',938,len(run.LAGS),PIN)


if __name__=='__main__':
    check(len(sys.argv)==2)
    audit(Path(sys.argv[1]))
