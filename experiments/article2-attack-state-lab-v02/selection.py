"""Train/validation-only parameter selection; test runs are explicitly rejected.

The objective is the equally weighted mean of Macro-F1 over three prespecified
observability conditions. These are repeated views of the SAME runs, not new
independent experimental units. Brier score and refusal rate break exact ties.
"""
from __future__ import annotations
import dataclasses
import itertools
import numpy as np
from method import Settings, Observation, labels, windows, replay, metrics

CONDITIONS=(('full',()),('no_auth',('auth',)),('no_flow',('flow',)))


def require_partition(runs, split):
    if not runs or any(r.get('split')!=split for r in runs):
        raise ValueError('Selection accepts only explicitly marked '+split+' runs.')


def selection_score(rows):
    return (float(np.mean([v['macro_f1'] for v in rows.values()])),
            -float(np.mean([v['brier'] for v in rows.values()])),
            -float(np.mean([v['unknown_fraction'] for v in rows.values()])))


class CachedObservation:
    """Cache observation logits for a validation sequence, not estimator decisions.

    Used only during parameter search. Live/replay computation timing always uses
    the unmodified Observation object. Windows and row order are checked by index.
    """
    def __init__(self, obs, rows):
        self.temperature=obs.temperature
        self.scores=obs.logits(rows)
    def logits(self, rows):
        return np.asarray([self.scores[r['index']] for r in rows])


def choose_settings(obs,a0,am,b0,validation,step,base,variant):
    require_partition(validation,'validation')
    prepared={}
    for name,missing in CONDITIONS:
        prepared[name]=[]
        for r in validation:
            w=windows(r,step,base.horizon,missing)
            prepared[name].append((w,labels(r,w),CachedObservation(obs,w)))
    best=None;trials=[]
    for lam,L,u,rule in itertools.product([.6,.85],[1,2],[.35,.55],['completeness','constant']):
        s=dataclasses.replace(base,lambda_max=lam,confirmations=L,theta_u=u,weight_rule=rule)
        by_condition={}
        for condition,seq in prepared.items():
            yy=[];out=[]
            for w,y,cached in seq:
                yy.extend(y);out.extend(replay(w,cached,a0,am,b0,s,variant))
            m=metrics(yy,out)
            # Cache runtime is not a timing result for the scientific method.
            m.pop('compute_p95_ms',None)
            by_condition[condition]=m
        score=selection_score(by_condition)
        trials.append({'settings':dataclasses.asdict(s),'selection_score':list(score),
                       'validation_conditions':by_condition})
        if best is None or score>best[0]:best=(score,s)
    return best[1],trials


def observation_fit(train,validation,step,s,context):
    require_partition(train,'train');require_partition(validation,'validation')
    if {r['family'] for r in train}&{r['family'] for r in validation}:
        raise ValueError('Training and validation families must be disjoint.')
    x=[];y=[]
    for missing in ((),('auth',),('flow',),('http',)):
        for r in train:
            w=windows(r,step,s.horizon,missing);x.extend(w);y.extend(labels(r,w))
    obs=Observation(context).fit(x,np.asarray(y))
    x=[];y=[]
    for _,missing in CONDITIONS:
        for r in validation:
            w=windows(r,step,s.horizon,missing);x.extend(w);y.extend(labels(r,w))
    obs.calibrate(x,np.asarray(y))
    return obs


def selected_trial(trials):
    return max(trials,key=lambda t:tuple(t['selection_score']))
