"""Paired validation and independent process timing of frozen two-view model."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from phase_background import BackgroundStream
from phase_replay.background_fit import frames, frozen
from phase_replay.rank_check import (check, write, PROFILES, cohort, compare, sensitivity,
                                      threadpool_limits, match)
from phase_replay.rank_delivery import serve, measure, check_timing

PIN = '0c493f776cd7fbbe49e41cb6177c489ac755365325350c79446fdce570e529f0'
KIND = 'offline.local.process.roundtrip.background.v1'


def verify(root, destination=None):
    heads = frozen(PIN)
    test, archive = cohort(root)
    if destination:
        log = measure(archive, destination/'background_trace.json',script=__file__,kind=KIND,pin=PIN)
    else:
        log = json.loads((HERE/'background_trace.json').read_bytes())
    timing = check_timing(archive,log,heads['background'],kind=KIND,pin=PIN,project=frames)
    earlier = json.loads((HERE/'order_result.json').read_bytes())
    ranked = json.loads((HERE/'rank_result.json').read_bytes())
    results = {}
    for p in ('r05',*PROFILES):
        records = test if p=='r05' else [r for r in archive if r['profile']==p]
        check(len(records)==(36 if p=='r05' else 72), 'unexpected profile size')
        item = compare(records,heads,earlier[p],project=frames)
        points = {r['run']:r for r in ranked[p]['runs']}
        for method,s in item['methods'].items():
            stats = s['all']
            pairs = {}
            alt = 'ranked_max' if method.endswith('_max') else 'ranked'
            for run in item['runs']:
                old = points[run['run']]
                f = run['family']
                check(old['family']==f,'bad pair')
                pairs[f] = pairs.get(f,0)+run[method][0]-old[alt][0]
            s['paired'][alt] = dict(better=sum(x>0 for x in pairs.values()),
                         same=sum(x==0 for x in pairs.values()),worse=sum(x<0 for x in pairs.values()),
                         net=sum(pairs.values()))
            print(p,method,stats['correct'],stats['excluded'],stats['ambiguous'],
                  round(stats['macro_f1'],5),s['transitions']['hits_250ms'],
                  s['transitions']['held_250ms'],flush=True)
        if p!='r05':
            item['timing'] = timing[p]
            print('delivery',timing[p]['timely_same_state'],timing[p]['pass_phase'],flush=True)
            item['faults'] = sensitivity(records,*heads['background'],project=frames)
            check(item['faults']['intact']['confusion']==timing[p]['confusion']==
                  item['methods']['background']['all']['confusion'], 'disagreeing calls')
        results[p] = item
    if destination:
        write(destination/'background_result.json',results)
    else:
        match(results,json.loads((HERE/'background_result.json').read_bytes()))


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        model,settings = frozen(PIN)['background']
        serve(model,BackgroundStream(**settings))
    else:
        with threadpool_limits(limits=1):
            verify(Path(sys.argv[1]),Path(sys.argv[2]) if len(sys.argv)==3 else None)
