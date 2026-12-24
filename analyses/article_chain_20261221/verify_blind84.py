"""Transport regression on known synthetic aggregate runs. Not a blind experiment."""
from collections import Counter
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_replay.blind_windows import CUT, digest, pack, parse, predict, MODELS
from phase_replay.blind_review import review
from phase_replay.replay import GRID, runs, check
from phase_replay.order_delivery import sanitize

P = LAB/'phase_replay'


def ns(t):
    return int(round(t*1.e9))


def convert(record, ids):
    events = [[] for _ in GRID]
    for event in sorted(record['events'],key=lambda x:x['received_s']):
        item = sanitize(event)
        item['received_ns'] = ns(item.pop('received_s'))
        item['occurred_ns'] = ns(item.pop('occurred_s'))
        k = item['received_ns']//CUT
        if k>=len(GRID):
            continue
        if item['source']=='http' and item['method'] not in ('GET','POST'):
            item['method'] = 'other'
        events[k].append(item)
    flags = {s:record['source_status'][s]=='available' for s in ('auth','flow','http')}
    return [pack(dict(ids,window=k+1,sources=flags,events=e)) for k,e in enumerate(events)]


def reference(record, ids):
    stop = CUT*len(GRID)
    changes = sorted((ns(row['time_s']),row['state']) for row in record['truth'] if ns(row['time_s'])<stop)
    if changes[0][0]>0:
        changes.insert(0,(0,None))
    spans = [dict(start_ns=begin,stop_ns=end,phase=q)
             for (begin,q),(end,_) in zip(changes,changes[1:]+[(stop,None)])]
    return pack(dict(ids,intervals=spans))


def verify(root):
    journal = runs(root,'r06')
    traces = {name:dict(json.loads((P/file).read_bytes())['runs']) for name,file in
              [('ordered','delivery_trace.json'),('background','background_trace.json')]}
    same = Counter()
    seen = 0
    totals = {name:Counter() for name in MODELS}
    sums = []
    # Reorder unrelated run windows in batches to test interleaving without
    # assigning records to fictitious parallel tasks within a mixed stream.
    for i in range(0,len(journal),6):
        group = journal[i:i+6]
        keys = [dict(session=digest(str(i+j).encode())[:16],task='aggregate000') for j in range(len(group))]
        identifiers = {k['session']:r['run_id'] for r,k in zip(group,keys)}
        inputs = [convert(r,k) for r,k in zip(group,keys)]
        blob = b''.join(x for window in zip(*inputs,strict=True) for x in window)
        plan = pack(dict(version='blind-windows/1',models=MODELS,
                         tasks=[dict(k,windows=len(GRID)) for k in keys],observation_sha256=digest(blob)))
        ref = b''.join(reference(r,k) for r,k in zip(group,keys))
        ref_sha = digest(ref)
        output = predict(plan,digest(plan),blob)
        sealed = digest(output)
        sums.append(sealed)
        for row in parse(output)['rows']:
            rid = identifiers[row['session']]
            for name,result in row['answers'].items():
                q = result['possible'][0] if len(result['possible'])==1 else 6
                same[name] += int(q==traces[name][rid][row['window']-1][1])
            seen += 1
        report = review(plan,digest(plan),output,sealed,ref,ref_sha)
        for name,data in report['results'].items():
            totals[name].update({k:data[k] for k in ('known','correct','excluded','ambiguous')})
    check(seen==25920 and all(same[n]==seen for n in MODELS),'changed response')
    return dict(replay_only=True, windows=seen,matched=same,counts=totals,
                batches=len(sums),batches_sha256=digest(pack(sums)))


if __name__=='__main__':
    data = verify(Path(sys.argv[1]))
    print(json.dumps(data,sort_keys=True,indent=2))
    if '--verify' in sys.argv:
        check(data==json.loads(Path(__file__).with_suffix('.json').read_bytes()),'changed replay')
