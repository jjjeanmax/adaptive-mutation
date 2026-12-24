"""Paired, retrospective check of the fixed pace models. No fitting here."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0,str(LAB))
from phase_pace import PaceStream
from phase_replay.pace_fit import frames, frozen
from phase_replay.rank_check import (check, write, PROFILES, cohort, compare, sensitivity,
                                      threadpool_limits, match)
from phase_replay.rank_delivery import serve, measure, check_timing

PIN = 'b7e4b96258a630068f9fc4d5d003eb8db17cf4c93e4ee915680bc7669296c1c4'
KIND = 'offline.local.process.roundtrip.pace.v1'
DEST = LAB.parents[1]/'analyses'/'article_chain_20261221'


def verify(root, destination=None):
    heads = frozen(PIN)
    test, archive = cohort(root)
    if destination:
        log = measure(archive,destination/'pace86_trace.json',script=__file__,kind=KIND,pin=PIN)
    else:
        log = json.loads((DEST/'pace86_trace.json').read_bytes())
    timing = check_timing(archive,log,heads['pace'],kind=KIND,pin=PIN,project=frames)
    earlier = json.loads((HERE/'order_result.json').read_bytes())
    background = json.loads((HERE/'background_result.json').read_bytes())
    results = {}
    for p in ('r05',*PROFILES):
        records = test if p=='r05' else [r for r in archive if r['profile']==p]
        check(len(records)==(36 if p=='r05' else 72), 'unexpected profile size')
        item = compare(records,heads,earlier[p],project=frames)
        points = {r['run']:r for r in background[p]['runs']}
        local = {r['run']:r for r in item['runs']}
        for method,value in item['methods'].items():
            stats = value['all']
            suffix = '_max' if method.endswith('_max') else ''
            for alt,previous in [('background',points),('control',local)]:
                if method==alt+suffix:
                    continue
                pairs = {}
                for run in item['runs']:
                    old = previous[run['run']]
                    f = run['family']
                    check(old['family']==f,'bad pair')
                    pairs[f] = pairs.get(f,0)+run[method][0]-old[alt+suffix][0]
                value['paired'][alt+suffix] = dict(better=sum(x>0 for x in pairs.values()),
                       same=sum(x==0 for x in pairs.values()),worse=sum(x<0 for x in pairs.values()),
                       net=sum(pairs.values()))
            print(p,method,stats['correct'],stats['excluded'],stats['ambiguous'],
                  round(stats['macro_f1'],5),value['transitions']['hits_250ms'],
                  value['transitions']['held_250ms'],flush=True)
        if p!='r05':
            item['timing'] = timing[p]
            print('delivery',timing[p]['timely_same_state'],timing[p]['pass_phase'],flush=True)
            item['faults'] = sensitivity(records,*heads['pace'],project=frames)
            check(item['faults']['intact']['confusion']==timing[p]['confusion']==
                  item['methods']['pace']['all']['confusion'], 'disagreeing calls')
        results[p] = item
    if destination:
        write(destination/'pace86_result.json',results)
    else:
        match(results,json.loads((DEST/'pace86_result.json').read_bytes()))


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        model,settings = frozen(PIN)['pace']
        serve(model,PaceStream(**settings))
    else:
        with threadpool_limits(limits=1):
            verify(Path(sys.argv[1]),Path(sys.argv[2]) if len(sys.argv)==3 else None)
