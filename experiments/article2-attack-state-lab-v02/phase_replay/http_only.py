"""An explicitly separate one-source comparison for passive HTTP archives."""
from collections import Counter
import json
from pathlib import Path
import sys
import numpy as np
from sklearn.feature_extraction import DictVectorizer

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0, str(LAB))
from phase_replay.order_fit import sha, write, fit, threadpool_limits
from phase_replay.replay import GRID, PROFILES, targets, metrics, runs, check
from phase_order import _project
from phase_observations import observe
from state_estimator import SequenceStateEstimator

SETTINGS = dict(gap=.020, span=.6, ordered=True, sizes=True)
MODEL = HERE/'ordered'/'http.json'


def windows(raw, ends):
    data = []
    for event in raw:
        check(event['source']=='http', 'expected only HTTP')
        data.append(observe(event))
    data.sort(key=lambda x:x[0])
    previous = 0.
    cursor = 0
    history = []
    for end in ends:
        check(abs(end-previous-.2)<1.e-8, 'expected consecutive 200 ms cuts')
        k = cursor
        while cursor < len(data) and data[cursor][0] < end:
            cursor += 1
        history = [e for e in history if e[0] >= round(end-.8, 10)] + data[k:cursor]
        yield (_project(history, end, .020, .6, True),
               'observed' if k != cursor else 'empty_window')
        previous = end


def project_run(r):
    check(r['source_status']['http']=='available', 'missing HTTP')
    return windows([e for e in r['events'] if e['source']=='http'], GRID)


def training(root):
    records = runs(root, 'r05')
    tr = [r for r in records if r['split']=='train']
    va = [r for r in records if r['split']=='validation']
    check(len(tr)==len(va)==36 and
          not {r['family'] for r in tr} & {r['family'] for r in va}, 'family overlap')
    tx = [x for r in tr for x,_ in project_run(r)]
    ty = np.asarray([q for r in tr for q,_ in targets(r,GRID)])
    vx, available = zip(*(item for r in va for item in project_run(r)))
    vy = np.asarray([q for r in va for q,_ in targets(r,GRID)])
    normal = np.asarray([r['scenario']==0 for r in va for _ in GRID])
    count = Counter(k for x in tx for k in x)
    vec = DictVectorizer()
    train_x = vec.fit_transform([{k:v for k,v in x.items() if count[k]>=5} for x in tx])
    data = (vec.get_feature_names_out().tolist(),train_x,ty,vec.transform(vx),vy,
            np.asarray(available)=='observed',normal)
    info, params = fit(data, SETTINGS, 1.0)
    params.update(sources=['http'], projection=sha(LAB/'phase_order.py'))
    print(info)
    write(MODEL, params)
    print(sha(MODEL))


def frozen(digest):
    check(sha(MODEL)==digest,'wrong HTTP classifier')
    params = json.loads(MODEL.read_bytes())
    check(params['sources']==['http'] and params['settings']==SETTINGS and
          params['projection']==sha(LAB/'phase_order.py'), 'HTTP projection mismatch')
    return SequenceStateEstimator(params)


def decisions(head, frames):
    d = [head.score(x,s) for x,s in frames]
    p = np.asarray([r.probabilities for r in d])
    k = np.asarray([v.possible[0] if len(v.possible)==1 else 6 for v in d])
    return dict(forced=(p.argmax(1),p), checked=(k,p))


def evaluate(root, digest):
    model = frozen(digest)
    result = {}
    held = runs(root, 'r06')
    for profile in ('r05', *PROFILES):
        cohort = ([r for r in runs(root,'r05') if r['split']=='test'] if profile=='r05'
                  else [r for r in held if r['profile']==profile])
        rows = []
        for r in cohort:
            pred = decisions(model,project_run(r))
            y,changes = zip(*targets(r,GRID))
            rows.append(dict(y=y,changes=changes,pred=pred,normal=r['scenario']==0))
        result[profile]={}
        for name in ('forced','checked'):
            negative = np.concatenate([r['pred'][name][0] for r in rows if r['normal']])
            v = metrics(rows,name)
            result[profile][name] = dict(all=v, s0=dict(n=len(negative),
                false_active=int(((negative>0)&(negative<6)).sum()),unknown=int((negative==6).sum())))
            print(profile,name,v['correct'],v['excluded'],v['ambiguous'],round(v['macro_f1'],4))
    return result


if __name__ == '__main__':
    with threadpool_limits(limits=1):
        if len(sys.argv)==2:
            training(Path(sys.argv[1]))
        else:
            report = evaluate(Path(sys.argv[1]), sys.argv[2])
            if len(sys.argv)>3:
                write(Path(sys.argv[3]),report)
            else:
                for p, methods in json.loads((HERE/'http_result.json').read_bytes()).items():
                    for arm, row in methods.items():
                        check(row['all']['confusion']==report[p][arm]['all']['confusion'], 'matrix')
                        check(row['s0']==report[p][arm]['s0'], 'negative control')
