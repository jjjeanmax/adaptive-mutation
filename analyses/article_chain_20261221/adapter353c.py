"""Separate historical producer imports from the 353 scorer's own module.

sender/deploy.py records every currently loaded lab module. The forecast
extension wasn't a producer of either old database. Start with the old
verifier's imports, check the exact pre-existing manifest in each archive
and evaluate that same import set inside the original verifier. No changes
to forecasts, log files, digests, code of the producer, or outcome checks.
"""
from pathlib import Path
import json
import runpy
import sys

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
PATH=HERE/'closed_loop/demand41'
sys.path[:0]=[str(LAB),str(PATH),str(HERE)]
import verify41 as v


if __name__=='__main__':
    initial=v.pins()
    for name in v.SEALS:
        recorded=json.loads((PATH/name/'code.json').read_bytes())
        v.check({n:v.digest(x) for n,x in v.old.at_30e51bf(initial.copy()).items()}
                ==recorded,'original producer manifest')
    import capture353c as c
    v.check(c.pins()==json.loads(c.SEAL.read_bytes())['pins'],'forecast sources')
    extension='workflow_phase_review/task_demand_map.py'
    v.check(extension not in initial and v.pins()==initial|{
        extension:(LAB/extension).read_bytes().replace(b'\r\n',b'\n')
    },'unexpected module difference')
    # Retain the module in c.w for the pinned scoring script, not as a producer.
    v.check(sys.modules.pop(c.w.__name__) is c.w,'module identity')
    v.check(v.pins()==initial,'changed producer')
    runpy.run_path(str(HERE/'score353c.py'),run_name='__main__')
    v.check(v.pins()==initial,'producer after validation')
