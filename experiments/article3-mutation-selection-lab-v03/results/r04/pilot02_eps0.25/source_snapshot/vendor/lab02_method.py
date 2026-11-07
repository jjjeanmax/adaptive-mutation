"""lab02/r05; Article 2, sections 4.1--4.7: train-only fitting, causal replay, auditable P0/P1.

All time values in this module are relative seconds. Replay latency is NOT a
measurement of a continuously running online deployment. No ground truth, actor,
scenario name or literal route is accepted by the inference feature interface.
"""
from __future__ import annotations
import copy
import dataclasses
import itertools
import math
import time
from typing import Any
import numpy as np
from scipy.optimize import minimize_scalar
from scipy.special import logsumexp, softmax
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, confusion_matrix

K = 6
SOURCES = ('http', 'auth', 'flow')
BASE = ('requests', 'error_fraction', 'post_fraction', 'targets', 'new_targets',
        'paths', 'bytes_mean', 'latency_mean', 'auth_attempts', 'auth_failures',
        'auth_successes', 'internal_connections', 'internal_bytes')
REACTION = ('post_change_errors', 'post_change_lookups', 'time_since_change',
            'recovery_observed', 'recovery_elapsed')
GROUPS = np.array([0]*8 + [1]*3 + [2]*2 + [0]*5)


def completeness(mask: list[int], weights: list[float] | None = None) -> float:
    a = np.asarray(mask, dtype=float)
    w = np.ones(len(a)) if weights is None else np.asarray(weights, dtype=float)
    if a.shape != w.shape or not len(a) or not np.isfinite(w).all() or np.any(w < 0) or w.sum() <= 0:
        raise ValueError('Source weights must be nonnegative, aligned and have a positive sum.')
    if not np.isin(a, [0, 1]).all():
        raise ValueError('Availability mask must be binary.')
    return float(a @ w / w.sum())


def fuse(prior: np.ndarray, observation: np.ndarray, weight: float) -> np.ndarray:
    """Section 4.4, log-linear pool, not an exact Bayesian update."""
    prior, observation = np.asarray(prior, float), np.asarray(observation, float)
    if (prior.shape != observation.shape or prior.ndim != 1 or not len(prior)
            or not np.isfinite(prior).all() or not np.isfinite(observation).all()
            or np.any(prior < 0) or np.any(observation < 0)
            or prior.sum() <= 0 or observation.sum() <= 0):
        raise ValueError('Invalid probability vectors.')
    if not 0 <= weight <= 1:
        raise ValueError('weight must belong to [0, 1]')
    return softmax((1-weight)*np.log(np.maximum(prior, 1e-12)) +
                   weight*np.log(np.maximum(observation, 1e-12)))


def windows(run: dict, step: float, horizon: float = 1.0,
            missing: tuple[str, ...] = (), delay: float = 0.0) -> list[dict]:
    """Use observed receipt times, not truth intervals, to build ALL full windows.

    Delayed variants add a declared simulated delivery delay before aggregation.
    Late arrivals enter the receipt-time window: they are not inserted backwards.
    Mask represents the explicitly disabled collectors, never inferred from silence.
    """
    if not all(math.isfinite(x) for x in (step, horizon, delay)) or step <= 0 or horizon <= 0 or delay < 0 or set(missing)-set(SOURCES):
        raise ValueError('Invalid window, context or collector configuration.')
    mask = [int(s not in missing) for s in SOURCES]
    ev = sorted((e for e in run['events'] if e['source'] not in missing),
                key=lambda e: e['received_s'])
    muts = sorted(run['mutations'], key=lambda m: m['completed_s'])
    seen, result, pos = set(), [], 0
    for k in range(int(math.floor((run.get('observation_end_s', run['end_s']) + 1e-10)/step))):
        lo, hi = k*step, (k+1)*step
        now = []
        while pos < len(ev) and ev[pos]['received_s'] + delay < hi:
            e = ev[pos]; pos += 1
            if e['received_s'] + delay >= lo:
                now.append(e)
        http = [e for e in now if e['source'] == 'http']
        auth = [e for e in now if e['source'] == 'auth']
        flow = [e for e in now if e['source'] == 'flow']
        targets = {e['target'] for e in http}
        n = len(http)
        z = [n, sum(e['status'] >= 400 or e['status'] == 0 for e in http)/max(1,n),
             sum(e['method'] == 'POST' for e in http)/max(1,n), len(targets),
             len(targets-seen), len({e['path'] for e in http}),
             sum(e['bytes'] for e in http)/max(1,n),
             sum(e['latency_ms'] for e in http)/max(1,n),
             len(auth), sum(not e['success'] for e in auth), sum(e['success'] for e in auth),
             len(flow), sum(e['bytes'] for e in flow)]
        seen.update(targets)
        # Strictly before the right boundary: no future control event.
        past = [m for m in muts if max(m['completed_s'], m.get('received_s', m['completed_s'])) < hi]
        latest = past[-1] if past else None
        ctx = bool(latest and 0 <= hi-latest['completed_s'] <= horizon)
        r = [0.0]*5
        if ctx:
            t0 = latest['completed_s']
            received = [e for e in ev if t0 <= e['occurred_s'] and e['received_s']+delay < hi]
            successes = [e for e in received if e['source']=='http' and
                         e['target']==latest['to'] and 200 <= e['status'] < 300]
            recovered = min((e['occurred_s'] for e in successes), default=None)
            r = [sum(e['target']==latest['from'] and e['status']>=400 and
                     e['occurred_s']>=t0 for e in http),
                 sum(e['target']=='registry' and e['occurred_s']>=t0 for e in http),
                 hi-t0, int(recovered is not None), 0 if recovered is None else recovered-t0]
        # Context remains observable from the independent controller even if HTTP is unavailable.
        # All r columns are masked with http by the model; context selects A only in P1.
        result.append({'index':k, 'end_s':hi, 'z':z, 'r':r, 'mask':mask[:],
                       'context':int(ctx), 'd':completeness(mask),
                       'events':len(now)})
    return result


def labels(run: dict, rows: list[dict]) -> np.ndarray:
    """Attach reference phase only AFTER feature construction."""
    ts = sorted(run['truth'], key=lambda t: t['time_s'])
    return np.array([next(t['state'] for t in reversed(ts) if t['time_s'] < w['end_s'])
                     for w in rows], dtype=int)


@dataclasses.dataclass
class Settings:
    horizon: float = 1.0
    alpha: float = 0.5
    lambda_min: float = 0.15
    lambda_max: float = 0.8
    theta_u: float = 0.4
    theta_m: float = 0.05
    theta_fast: float = 0.92
    confirmations: int = 2
    max_age: float = 2.0
    min_context_pairs: int = 8
    detection_horizon: float = 1.5
    weight_rule: str = "completeness"

    def __post_init__(self):
        if self.weight_rule not in ("completeness", "constant"):
            raise ValueError("Unknown observation weight rule.")
        if not 0 <= self.lambda_min <= self.lambda_max <= 1:
            raise ValueError('Invalid observation weights')
        if not (0 <= self.theta_u <= self.theta_fast <= 1 and 0 <= self.theta_m <= 1):
            raise ValueError('Invalid decision thresholds')
        if (not all(math.isfinite(v) for v in dataclasses.asdict(self).values() if isinstance(v, (int, float)))
                or min(self.horizon, self.alpha, self.max_age, self.detection_horizon) <= 0
                or not isinstance(self.confirmations, int) or self.confirmations < 1
                or self.min_context_pairs < 1):
            raise ValueError('Invalid positive settings')


class Confirmation:
    def __init__(self, settings: Settings):
        self.s = settings
        self.last = self.candidate = -1
        self.count = 0
        self.last_supported = -math.inf

    def step(self, b: np.ndarray, d: float, t: float) -> tuple[int, bool]:
        order = np.argsort(b)
        j = int(order[-1])
        if d <= 0 or b[j] < self.s.theta_u or b[j]-b[order[-2]] < self.s.theta_m:
            self.count = 0; self.candidate = -1
            return -1, False
        if j == self.last:
            self.last_supported = t; self.candidate = -1; self.count = 0
            return j, False
        self.count = self.count+1 if self.candidate == j else 1
        self.candidate = j
        if self.count >= self.s.confirmations or b[j] >= self.s.theta_fast:
            old = self.last
            self.last = j; self.last_supported = t; self.count = 0; self.candidate = -1
            return j, old >= 0 and old != j
        return (self.last if t-self.last_supported <= self.s.max_age else -1), False


def transition_fit(sequences: list[tuple[list[dict], np.ndarray]], settings: Settings,
                   contextual: bool) -> tuple[np.ndarray, np.ndarray, np.ndarray, list[int]]:
    counts = np.zeros((2,K,K)); starts = np.ones(K)*settings.alpha
    for rows, y in sequences:
        if len(y): starts[y[0]] += 1
        for k in range(1,len(y)):
            counts[int(rows[k]['context']) if contextual else 0, y[k-1], y[k]] += 1
    if contextual:
        base = counts[0]+settings.alpha
    else:
        base = counts.sum(axis=0)+settings.alpha
    a0 = base/base.sum(axis=1, keepdims=True)
    am = counts[1]+settings.alpha
    am /= am.sum(axis=1, keepdims=True)
    fallback = []
    for j in range(K):
        if not contextual or counts[1,j].sum() < settings.min_context_pairs:
            am[j] = a0[j]; fallback.append(j)
    return a0, am, starts/starts.sum(), fallback


class Observation:
    def __init__(self, context: bool):
        self.context = context

    def raw(self, rows):
        return np.asarray([w['z']+(w['r'] if self.context else []) for w in rows],dtype=float)

    def design(self, rows):
        raw = self.raw(rows)
        groups = GROUPS[:raw.shape[1]]
        masks = np.asarray([w['mask'] for w in rows])
        x = (raw-self.mean)/self.scale
        x *= masks[:,groups]
        return np.column_stack([x,masks])

    def fit(self, rows, y):
        if set(y) != set(range(K)):
            raise ValueError('Training partition must contain all six states; collect more runs.')
        raw = self.raw(rows)
        # Missing-source zeros are placeholders, not observed training values.
        present = np.asarray([w['mask'] for w in rows])[:, GROUPS[:raw.shape[1]]].astype(bool)
        counts = present.sum(axis=0)
        if np.any(counts == 0):
            raise ValueError('Every feature group needs observed training data.')
        self.mean = np.where(present, raw, 0).sum(axis=0)/counts
        self.scale = np.sqrt(np.where(present, (raw-self.mean)**2, 0).sum(axis=0)/counts)
        self.scale[self.scale < 1e-9] = 1.0
        # Fixed hyperparameters; no test-dependent search.
        self.model = LogisticRegression(C=1.0, solver='lbfgs', max_iter=1500)
        self.model.fit(self.design(rows), y)
        self.coef = self.model.coef_.copy(); self.intercept = self.model.intercept_.copy()
        self.temperature = 1.0
        return self

    def logits(self, rows):
        return self.design(rows)@self.coef.T+self.intercept

    def calibrate(self, rows, y):
        scores = self.logits(rows)
        def nll(logt):
            z = scores/np.exp(logt)
            return float(np.mean(logsumexp(z,axis=1)-z[np.arange(len(y)), y]))
        fit = minimize_scalar(nll, bounds=(math.log(.25),math.log(4.0)),method='bounded')
        self.temperature = float(np.exp(fit.x)) if fit.success else 1.0
        self.validation_nll = nll(math.log(self.temperature))

    def probabilities(self, rows):
        return softmax(self.logits(rows)/self.temperature,axis=1)

    def export(self):
        return {'context':self.context, 'mean':self.mean.tolist(), 'scale':self.scale.tolist(),
                'coef':self.coef.tolist(),'intercept':self.intercept.tolist(),
                'temperature':self.temperature,
                'features':list(BASE)+(list(REACTION) if self.context else [])+['a_'+s for s in SOURCES]}


class Estimator:
    """Stateful, label-free inference shared by online measurement and replay.

    P1-reaction uses reaction features with the global matrix; P1-matrix uses
    the base observation model with context-specific transitions. Settings for
    each variant must be selected on validation runs, never test errors.
    """
    def __init__(self, obs, a0, am, b0, settings, variant='P1'):
        allowed = {'B1','P0','P1','P1-fixedlambda','P1-reaction','P1-matrix','P1-no-confirm','P1-completeness'}
        if variant not in allowed:
            raise ValueError('Unknown estimator variant')
        self.obs, self.a0, self.am = obs, np.asarray(a0), np.asarray(am)
        self.b = np.asarray(b0,dtype=float).copy()
        self.s, self.variant = settings, variant
        self.gate = Confirmation(settings)
        self.previous_time = -math.inf

    def step(self, row):
        if row['end_s'] <= self.previous_time:
            raise ValueError('Windows must arrive in strictly increasing order.')
        self.previous_time = row['end_s']
        started = time.perf_counter()
        scores = self.obs.logits([row])[0]
        p = softmax(scores/self.obs.temperature)
        use_context = self.variant in ('P1','P1-fixedlambda','P1-matrix','P1-no-confirm','P1-completeness') and bool(row['context'])
        prior = self.b@(self.am if use_context else self.a0)
        d = float(row['d'])
        if not 0 <= d <= 1: raise ValueError('d must belong to [0, 1]')
        weight = (self.s.lambda_max if self.variant=='P1-fixedlambda' or (self.s.weight_rule=='constant' and self.variant!='P1-completeness') else
                  self.s.lambda_min+(self.s.lambda_max-self.s.lambda_min)*d)
        weight = weight if d>0 else 0.0
        if self.variant == 'B1':
            self.b = p if d>0 else prior
            decision = int(np.argmax(p)) if d>0 else -1
            changed = False
        else:
            self.b = fuse(prior,p,weight) if d>0 else prior
            decision,changed = self.gate.step(self.b,d,row['end_s'])
        elapsed = time.perf_counter()-started
        return {'window':row['index'],'end_s':row['end_s'],
                'decision_replay_s':row['end_s']+elapsed,
                'compute_ms':elapsed*1000,'d':d,'lambda':weight,
                'context_matrix':int(use_context),'weight_rule':self.s.weight_rule,'scores':scores.tolist(),
                'p_obs':p.tolist(),'prior':prior.tolist(),'b':self.b.tolist(),
                'observation_prediction':int(np.argmax(p)) if d>0 else -1,
                'fusion_prediction':int(np.argmax(self.b)) if d>0 else -1,
                'prediction':decision,'confirmed_change':changed,
                'candidate':self.gate.candidate,'candidate_count':self.gate.count,
                'last_supported_s':self.gate.last_supported if math.isfinite(self.gate.last_supported) else None}


def replay(rows: list[dict], obs: Observation, a0, am, b0,
           settings: Settings, variant: str = 'P1') -> list[dict]:
    """Causal retrospective inference. Timing is NOT online wall-clock timing."""
    est = Estimator(obs,a0,am,b0,settings,variant)
    return [est.step(row) for row in rows]


def load_observation(data: dict) -> Observation:
    obs = Observation(data['context'])
    for key in ('mean','scale','coef','intercept'):
        setattr(obs,key,np.asarray(data[key],dtype=float))
    obs.temperature=float(data['temperature'])
    if not np.isfinite(obs.temperature) or obs.temperature <= 0:
        raise ValueError('Invalid saved temperature.')
    return obs


def metrics(y, output) -> dict:
    if not len(y) or len(y) != len(output):
        raise ValueError('Metrics require aligned, nonempty labels and predictions.')
    pred = np.asarray([o['prediction'] for o in output])
    b = np.asarray([o['b'] for o in output])
    truth = np.eye(K)[np.asarray(y)]
    cm = confusion_matrix(y,pred,labels=list(range(K))+[-1])[:K].tolist()
    return {'windows':len(y),'accuracy':float(np.mean(pred==y)),
            'macro_f1':float(f1_score(y,pred,labels=list(range(K)),average='macro',zero_division=0)),
            'brier':float(np.mean(np.sum((b-truth)**2,axis=1))),
            'unknown_fraction':float(np.mean(pred==-1)), 'confusion':cm,
            'compute_p95_ms':float(np.quantile([o['compute_ms'] for o in output],.95))}


def transition_metrics(run: dict, outputs: list[dict], horizon: float) -> dict:
    truth = sorted(run['truth'],key=lambda x:x['time_s'])
    changes = []
    previous = None
    for o in outputs:
        p = o['prediction']
        if p < 0: continue
        if previous is not None and p != previous:
            changes.append({'from':previous,'to':p,'time':o['decision_replay_s']})
        previous = p
    matched, delays, rows = set(), [], []
    for i in range(1,len(truth)):
        a,b = truth[i-1]['state'],truth[i]['state']
        if a==b: continue
        t=truth[i]['time_s']
        end=min(t+horizon,truth[i+1]['time_s'] if i+1<len(truth) else run['end_s'])
        candidates=[(j,c) for j,c in enumerate(changes) if j not in matched and
                    c['from']==a and c['to']==b and t <= c['time'] < end]
        delay=None
        if candidates:
            j,c=candidates[0];matched.add(j);delay=c['time']-t;delays.append(delay)
        rows.append({'transition_index':i,'from':a,'to':b,'truth_s':t,'delay_replay_s':delay})
    return {'truth_transitions':len(rows),'detected':len(delays),'missed':len(rows)-len(delays),
            'false_transitions':len(changes)-len(matched),'matched':rows,
            'median_delay_replay_s':float(np.median(delays)) if delays else None}
