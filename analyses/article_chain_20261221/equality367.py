"""Bit-exact verification. Use test inputs only, without test phases."""
from collections import Counter
import json
from hashlib import sha256
from pathlib import Path
import sys
import time
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from waiter367 import require, safe, fit, a
from calibrate364 import read_set
from phase_request_dual_suffix import DualSuffix
from anonymous365 import verify_or_write


def models():
    t0=time.perf_counter_ns()
    reference,tables=fit()
    require(tables==json.loads((HERE/'seal364b.json').read_bytes())['tables'])
    groups=([],[])
    for i,(*_,lines) in enumerate(read_set('train')):
        groups[i%2].extend(lines)
    t1=time.perf_counter_ns()
    compiled=DualSuffix.from_adjacent(*groups,reference)
    t2=time.perf_counter_ns()
    return reference,compiled,dict(fit_ns=t1-t0,compile_ns=t2-t1,
                                  exact_states=len(compiled.fast),method_states=len(compiled.slow))


def verify(reference,compiled):
    summary={}
    for path,checksum in a.PINS.items():
        data=safe(a.BASE/path).read_bytes()
        require(sha256(data).hexdigest()==checksum)
        report=Counter()
        digest=sha256()
        for rec in json.loads(zlib.decompress(data)):
            if rec['split'] not in ('held_out_test','test'):
                continue
            report['records']+=1
            by_actor=[[],[]]
            for row in rec['rows']:
                k=('legit','agent').index(row[5])
                by_actor[k].append((a.request(a.operation(row)),row[4]))
            for line in by_actor:
                if not line:
                    continue
                report['streams']+=1
                for mode in ('full','gap','missing_status'):
                    left,right=reference.stream(),compiled.stream()
                    for i,(query,status) in enumerate(line):
                        if mode=='gap' and i%79 in (11,12,13,14):
                            report['hidden']+=1
                            continue
                        if mode=='missing_status' and i%79 in (30,31):
                            status=None
                        a1=left.issue(i,*query)
                        a2=right.issue(i,*query)
                        if a1!=a2:
                            raise ValueError((path,report['records'],report['streams'],mode,i,a1,a2))
                        digest.update(bytes((a1,)))
                        report[mode]+=1
                        left.finish(status)
                        right.finish(status)
        require(report['records'] and report['full']==report['gap']+report['hidden'])
        summary[str(Path(path).stem)]=dict(**report,masks=digest.hexdigest())
        print(path,report,flush=True)
    return summary


if __name__=='__main__':
    source,compiled,timing=models()
    print(timing,flush=True)
    verify_or_write('equality367.json',verify(source,compiled))
