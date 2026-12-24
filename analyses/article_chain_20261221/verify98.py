"""Repeat under unrelated scope and local identifiers and rescaled byte counts."""
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure98 as worker
from score98 import MODES, HERE, read, require


def verify_row(saved, calls, probabilities):
    require(len(saved)==23 and saved[0]>0 and saved[1:]==worker.pack(calls,probabilities),
            'answer or posterior changed')


def reproduce(root,mode):
    d = read(mode+'98_trace')
    r = read(mode+'98_result')
    require(d['onset'] == worker.measure95.PIN and d['selection'] == worker.PIN == r['selection'] and
            r['trace'] == worker.sha(HERE/(mode+'98_trace.json')) and
            d['script'] == worker.sha(Path(worker.__file__)) and d['mode']==mode and
            d['methods']==list(worker.METHODS),'wrong input')
    bundle = worker.setup()
    n = 0
    for i, ((record, _, events), (uid, log)) in enumerate(zip(
            worker.streams(worker.data(root),mode), d['runs'], strict=True)):
        require(record['run_id'] == uid, 'wrong run')
        # Recode both sizes and local identifiers. Never rely on the magnitude
        # of an identifier or the common unit of a sensor.
        for e in events:
            if e['source'] == 'http':
                e['bytes'] *= 17
                e['local_ref'] = [11+7*v for v in e['local_ref']]
            elif e['source'] == 'flow':
                e['bytes'] *= 3
        scope = ('reproduction', str(i))
        for (t,batch),saved in zip(worker.slices(events,worker.DENSE),log,strict=True):
            calls,p = worker.infer(bundle,scope,t,batch,worker.SOURCES)
            verify_row(saved,calls,p)
            n += 1
        bundle[0].close(scope)
    require(n == 120204 and n == r['prior_classes_equal'], 'missing replay')
    return dict(mode=mode, trace=r['trace'], matched_rows=n, calls=4*n,
                posterior_values=18*n, verification='HTTP_x17_flow_x3_bijective_relabeling')


if __name__ == '__main__':
    root, mode, *flags = sys.argv[1:]
    require(mode in MODES and flags in ([], ['--write']), 'mode')
    with worker.threadpool_limits(limits=1):
        output = reproduce(Path(root),mode)
    if flags:
        with (HERE/(mode+'98_check.json')).open('x',encoding='utf8',newline='\n') as f:
            json.dump(output,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        require(output == read(mode+'98_check'), 'changed verification')
    print(mode,output['matched_rows'])
