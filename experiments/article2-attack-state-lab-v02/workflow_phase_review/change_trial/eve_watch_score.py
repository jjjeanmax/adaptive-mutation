"""Replay both decision points with raw kernel batches and verify the writer's three records."""
import json
from pathlib import Path
import sys
from types import SimpleNamespace

from . import eve_handle_score as handle, eve_watch, run
from .eve_ownership_score import equal
from ..evaluate import require
from ..relation import PHASES


ROOT = Path(__file__).with_name('eve_watch_measured')
INDEX = '74ce394f919c211cad85ff3ff6fa93a401bcee7f58ec51cbcd2f000f442bad1b'
CODE = '16b8bb87b72b51ad6b905bf8b694bef36fc29528'


def summary(records,history,calls):
    by_cut = {str(p):handle.summarize([r for r in records if r['part']==p],history) for p in (1,2)}
    pairs = [(history[v['index'],v['slot'],1],v) for v in records if v['part']==2]
    arms = ('dual','observed','kernel','snapshot_error','events_error','common_error','lost_batch',
            'crossed_dual','held','joined','consensus')
    events = {}
    for a in PHASES:
        for b in PHASES:
            group = [(x,y) for x,y in pairs if (x['opened'],y['opened'])==(a,b)]
            events[a+' -> '+b] = dict(n=len(group),both_timely_correct={
                arm:sum(all(z['timely'] and z['predicted'][arm]==(z['opened'],) for z in pair)
                        for pair in group) for arm in arms})
    groups = {}
    for moved in (False,True):
        second = [y for x,y in pairs if (x['opened']!=y['opened'])==moved]
        require(len(second)==(256 if moved else 768),'wrong relocation counts')
        groups['changed' if moved else 'unchanged'] = {
            k:handle.classify(second,'opened',k) for k in arms}
    return dict(plan=eve_watch.PLAN,code=CODE,index=INDEX,calls=calls,by_cut=by_cut,
                within_operation=events,second_by_change=groups)


def replay():
    return handle.replay(watch=SimpleNamespace(ROOT=ROOT,INDEX=INDEX,PLAN=eve_watch.PLAN,
                          PEERS=eve_watch.PEERS,Watch=eve_watch.Watch,summary=summary))


if __name__ == '__main__':
    report = replay()
    if sys.argv[1:]==['--verify']:
        require(equal(report,run.parse((ROOT/'summary.json').read_bytes())), 'summary changed')
        print('Replayed both judgments with 1536 event batches. Synthetic destination roles only.')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
