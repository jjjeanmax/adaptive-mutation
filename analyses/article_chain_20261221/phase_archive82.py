"""Additional replay of earlier 18-second runs. No archive classifiers used."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import tarfile

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_replay.order_check import load, check, write, metrics, threadpool_limits
from phase_replay.replay import GRID, runs, targets, stream
from phase_replay.transitions import summarize
from phase_replay.order_fit import frames
from phase_observations import FEATURES
import numpy as np
from scipy.special import softmax

PIN = '971aefe14217a805054d9da91f5bd58f9e1b6677a89292cd5a7c2098ec41fe45'
ENDS = GRID[:90]


def read(root):
    path = root/'article2_r04_20261031T181813Z.tar.gz'
    check(hashlib.sha256(path.read_bytes()).hexdigest()==PIN,'unexpected earlier archive')
    with tarfile.open(path,'r:gz') as f:
        rows = [json.load(f.extractfile(v)) for v in f
                if v.isfile() and '/runs/' in v.name and v.name.endswith('.json')]
    check(len(rows)==len({r['run_id'] for r in rows})==72,'r04 population')
    check(Counter(r['scenario'] for r in rows)=={k:12 for k in range(6)},'scenario population')
    return sorted(rows,key=lambda x:x['run_id'])


def verify(records,root):
    seeds, identifiers, labels, hashes = set(),set(),set(),set()
    def event_hash(r):
        return hashlib.sha256(json.dumps(r['events'],sort_keys=True).encode()).hexdigest()
    for cohort in ('r05','r06'):
        for r in runs(root,cohort):
            seeds.add(r['seed'])
            identifiers.add(r['run_id'])
            labels.update((item['state'],item['reason']) for item in r['truth'])
            hashes.add(event_hash(r))
    for r in records:
        check(r['code_revision']=='r04' and r['observation_end_s']==18.,'horizon')
        check(all((item['state'],item['reason']) in labels for item in r['truth']),'different label meaning')
        check(r['seed'] not in seeds and event_hash(r) not in hashes,'shared observation')
        check(all(r['source_status'][k]=='available' for k in ('http','auth','flow')),'missing source')
    return dict(reused_names=sum(r['run_id'] in identifiers for r in records),
                unique_seeds=len({r['seed'] for r in records}), shared_seeds=0, identical_raw_events=0)


def by_age(root):
    """Diagnostic only. Elapsed time since a true change is never a feature."""
    data = json.loads((LAB/'phase_replay'/'delivery_trace.json').read_bytes())['runs']
    ordered = runs(root,'r06')
    check(len(data)==len(ordered)==216, 'trace population')
    groups = {}
    for (rid,trace),record in zip(data,ordered):
        check(rid==record['run_id'] and len(trace)==120, 'unexpected trace')
        timeline = sorted((t['time_s'], t['state']) for t in record['truth'])
        for end,(_,call) in zip(GRID,trace):
            begin,q = next(v for v in reversed(timeline) if v[0]<end)
            period = 'after_600ms' if end-begin>.6 else 'first_600ms'
            profile = groups.setdefault(record['profile'],{})
            counts = profile.setdefault(period,{}).setdefault('q'+str(q),[0,0,0])
            counts[0 if call==q else 1 if call!=6 else 2] += 1
    for p,periods in groups.items():
        for values in periods.values():
            values['active'] = list(map(sum,zip(*(values['q'+str(q)] for q in range(1,6)))))
        check(sum(sum(v['active'])+sum(v['q0']) for v in periods.values())==8640,p)
    return groups


def study(root):
    from phase_replay.replay import project
    records = read(root)
    checks = verify(records,root)
    models, original = load()
    rows=[]
    for r in records:
        ev = stream(r)
        x = np.asarray([[row[k] for k in FEATURES] for _,row,_ in project(ev,ENDS)])
        scores = ((x-original['mean'])/original['scale']) @ np.array(original['weights']).T + original['bias']
        pred = dict(shares=(scores.argmax(1),softmax(scores,axis=1)))
        for key,(model,settings) in models.items():
            decisions = [model.score(x,quality) for x,quality in frames(ev,settings,ends=ENDS)]
            p = np.asarray([d.probabilities for d in decisions])
            pred[key+'_max'] = (p.argmax(1),p)
            pred[key] = (np.array([d.possible[0] if len(d.possible)==1 else 6 for d in decisions]),p)
        y, changes = zip(*targets(r,ENDS))
        rows.append(dict(y=y,changes=changes,pred=pred))
    results={}
    for name in rows[0]['pred']:
        neg = np.concatenate([row['pred'][name][0] for row,r in zip(rows,records) if r['scenario']==0])
        score = metrics(rows,name)
        temporal = summarize([(r['truth'], ENDS, z['pred'][name][0]) for r,z in zip(records,rows)])
        results[name] = dict(all=score,transitions=temporal,negative=dict(n=len(neg),
             active=int(((neg>0)&(neg<6)).sum()),unknown=int((neg==6).sum())))
        print(name,score['correct'],score['excluded'],score['ambiguous'],round(score['macro_f1'],5),
              [q for q,v in score['phases'].items() if v['could_pass']],results[name]['negative'])
    return dict(provenance=checks,methods=results)


if __name__ == '__main__' and len(sys.argv)==3 and sys.argv[2]=='--age':
    print(json.dumps(by_age(Path(sys.argv[1])),sort_keys=True,indent=2))
elif __name__ == '__main__':
    with threadpool_limits(limits=1):
        output=study(Path(sys.argv[1]))
    if len(sys.argv)>2:
        write(Path(sys.argv[2]),output)
    else:
        expected=json.loads((HERE/'phase_archive82.json').read_bytes())
        check(output['provenance']==expected['provenance'],'changed population')
        for k,r in output['methods'].items():
            check(r['all']['confusion']==expected['methods'][k]['all']['confusion'] and
                  r['transitions']==expected['methods'][k]['transitions'], 'updated outcomes')
