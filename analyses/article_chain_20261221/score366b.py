"""Reuse the unchanged 366 retrospective scorer, with isolated source callbacks."""
from collections import Counter
import json
from pathlib import Path
import sys
from types import FunctionType

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score366 as old
from ticks366b import forecast, selected, cases, require, a, ARMS, verify_or_write


def compare(archive, forecasts):
    def source():
        for rec in cases(archive):
            # Neither archive has R06's named profile labels. Used only for reporting.
            yield {**rec,'profile':archive}
    fn = FunctionType(old.score.__code__,dict(vars(old), ARMS=ARMS,
                      selected=lambda:selected(archive),cases=source))
    metrics = fn(forecasts)
    shifts = Counter()
    for rec in source():
        if not rec['scenario']:
            continue
        direct = old.ref.direct(rec)
        links = old.ref.compatibility(direct,rec['clients'])
        times = [t['time_s'] for t in rec['truth']]
        for i, out in forecasts[rec['run_id']].items():
            role,_ = links[i]
            if role=='ambiguous':
                continue
            lane = old.ref.ACTORS.index(role)
            rank = old.bisect_right(times,direct[i]['received_s'])-1
            q = rec['truth'][rank]['state'] if lane else 0
            exact = (1<<q,lane)
            shifts['known'] += 1
            shifts['changed'] += int(out[4]!=out[5])
            shifts['both_joint'] += int(out[4]==out[5]==exact)
            for k,arm in enumerate(ARMS):
                shifts[arm+'_joint'] += int(out[k]==exact)
                shifts[arm+'_wrong_line'] += int(out[k][1] not in (lane,None))
    for arm in ARMS:
        row = metrics['rows']['paired/'+arm+'/all']
        require([shifts[k] for k in ('known',arm+'_wrong_line',arm+'_joint')]==[row[0],row[4],row[5]])
    metrics['shift_check'] = shifts
    return metrics


if __name__ == '__main__':
    outputs,seal = forecast()
    require(a.encode(json.loads((HERE/'seal366b.json').read_bytes()))==a.encode(seal))
    metrics = {k:compare(k,v) for k,v in outputs.items()}
    verify_or_write('results366b.json',dict(seal=seal['sha256'],**metrics))
    for src,group in metrics.items():
        print(src,group['coverage'])
        for arm in ARMS:
            print(arm,group['rows']['paired/'+arm+'/all'],group['pairs'][arm+'/all'])
