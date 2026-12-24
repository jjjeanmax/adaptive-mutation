"""Learn frequent complete background groups on r05 train only."""
from bisect import bisect_left
from collections import Counter
import json
from pathlib import Path
import sys
import numpy as np
from sklearn.feature_extraction import DictVectorizer

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0,str(LAB))
from phase_background import BackgroundStream, dictionary
from phase_replay.rank_fit import (CODE, GRID, SOURCES, examples, rank, check, sha, select,
                                   write, runs, stream, threadpool_limits)
from state_estimator import SequenceStateEstimator

FILES = CODE + ('phase_background.py','phase_replay/background_fit.py',
                '../../analyses/article_chain_20261221/PLAN84.md')


def frames(events, settings, ends=GRID, sources=None):
    state = BackgroundStream(**settings)
    start = 0
    for i, end in enumerate(ends):
        stop = bisect_left(events, (end,), lo=start)
        yield state.cut(('archive','aggregate'),end,events[start:stop],
                        sources[i] if sources is not None else SOURCES)
        start = stop


def data(rows, mode, settings):
    x,y,avail,normal = [],[],[],[]
    for events, ends, labels, s0 in examples(rows,mode):
        for row,status in frames(events,settings,ends):
            x.append(row)
            avail.append(status=='observed')
        y.extend(labels)
        normal.extend([s0]*len(labels))
    check(len(x)==len(y),'alignment')
    return x,np.array(y),np.array(avail),np.array(normal)


def design(parts, valid):
    x = [row for part in parts for row in part[0]]
    y = np.concatenate([p[1] for p in parts])
    w = np.concatenate([np.full(len(p[1]),4320/(len(parts)*len(p[1]))) for p in parts])
    check(abs(sum(w)-4320)<1.e-6, 'unbalanced data')
    count = Counter(k for row in x for k in row)
    vec = DictVectorizer()
    train_x = vec.fit_transform([{k:v for k,v in row.items() if count[k]>=5} for row in x])
    val = [(vec.transform(vx),vy,avail,normal) for vx,vy,avail,normal in valid]
    return vec.get_feature_names_out().tolist(),train_x,y,w,val


def train(root, out):
    dev = runs(root,'r05')
    tr,va = [[r for r in dev if r['split']==k] for k in ('train','validation')]
    check(len(tr)==len(va)==36 and not {r['family'] for r in tr} & {r['family'] for r in va},
          'wrong development split')
    vocab = dictionary((r['family'],stream(r)) for r in tr if r['scenario']==0)
    check(bool(vocab),'empty dictionary')
    print('vocabulary',len(vocab),flush=True)
    candidates,models = [],{}
    for extra in (False,True):
        cfg = dict(vocabulary=vocab,extra=extra)
        tr_data = [data(tr,m,cfg) for m in ('standard','slow','overlay')]
        va_data = [data(va,m,cfg) for m in ('standard','held_pace')]
        for augmented in (False,True):
            prep = design(tr_data if augmented else tr_data[:1],va_data)
            for c in (.25,1.,4.):
                info,params = select(prep,cfg,c)
                candidates.append(dict(info,augmented=augmented))
                models[extra,augmented,c] = dict(params,augmented=augmented)
                print(extra,augmented,c,info['threshold'],rank(info['validation']),flush=True)
    def winning(extra):
        return max((k for k in models if k[0]==extra),key=lambda k:rank(models[k]['validation']))
    full,base = winning(True),winning(False)
    selected = dict(background=full,control=base,matched=(False,*full[1:]))
    out.mkdir(exist_ok=True)
    for name,key in selected.items():
        write(out/(name+'.json'),models[key])
    write(out/'selection.json',dict(selected=selected,candidates=candidates,
        fit_runs=36,validation_runs=36,source={s:sha(LAB/s) for s in FILES},
        models={k:sha(out/(k+'.json')) for k in selected}))
    print(selected,sha(out/'selection.json'))


def frozen(pin):
    folder = HERE/'background'
    manifest = folder/'selection.json'
    check(sha(manifest)==pin, 'selection changed')
    conf = json.loads(manifest.read_bytes())
    check({s:sha(LAB/s) for s in FILES}==conf['source'], 'source changed')
    heads = {}
    for key,digest in conf['models'].items():
        file = folder/(key+'.json')
        check(sha(file)==digest, 'weights changed')
        parameters = json.loads(file.read_bytes())
        heads[key] = SequenceStateEstimator(parameters),parameters['settings']
    return heads


if __name__=='__main__':
    with threadpool_limits(limits=1):
        train(Path(sys.argv[1]),Path(sys.argv[2]))
