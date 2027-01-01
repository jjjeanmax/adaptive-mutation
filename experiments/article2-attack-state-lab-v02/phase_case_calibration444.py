"""Cross-organization calibration of smoothed, nested triage scores.

All class priors and conditional rates for each training organization must
be estimated on other organizations. The end point is a case grade only.
"""
from math import fsum

import numpy as np


def levels(groups, omit=None):
    """Same k=4 and mass=20 as bounded. No source identifiers exported."""
    if groups.classes != 3 or not groups.rows:
        raise ValueError('expected three outcome classes')
    if omit is not None and (type(omit) is not int or omit not in range(4)):
        raise ValueError('fold')
    table = {}
    for key, sources in groups.rows.items():
        counts = [20*p for p in table[key[:-1]]] if key else [1.,1.,1.]
        used = False
        for org, v in sources.items():
            if omit is not None and org % 4 == omit:
                continue
            used = True
            w = 5./(4.+fsum(v))
            for i, n in enumerate(v):
                counts[i] += n*w
        if not key and not used:
            raise ValueError('empty training split')
        table[key] = (tuple(p/fsum(counts) for p in counts) if used else table[key[:-1]])
    return table


def features(table, key):
    prior = table[()]
    row = [prior]
    for i in range(1,6):
        prior = table.get(key[:i], prior) if i <= len(key) else prior
        row.append(prior)
    return row


def transform(probabilities):
    p = np.asarray(probabilities, dtype=np.float64)
    if (p.ndim != 3 or p.shape[1:] != (6,3) or not np.isfinite(p).all()
            or np.any(p<=0) or not np.allclose(p.sum(2),1,atol=1e-10,rtol=0)):
        raise ValueError('six positive distributions required')
    logits = np.log(p[:,:,:2]/p[:,:,2:])
    return np.column_stack((np.ones(len(p)), logits.reshape(len(p),12)))


def probabilities(x, coef):
    z = x[:,-2:] + x @ coef
    logits = np.column_stack((z, np.zeros(len(x))))
    values = np.exp(logits-logits.max(axis=1,keepdims=True))
    return values/values.sum(axis=1,keepdims=True)


def fit(x, masses, penalty=.001):
    """Rows aggregate identical features. Columns hold three weighted counts."""
    if (x.ndim!=2 or len(x)==0 or x.shape[1] not in (3,13)
            or masses.shape!=(len(x),3) or not np.isfinite(masses).all()
            or not np.isfinite(x).all() or np.any(masses<0) or masses.sum()<=0
            or not 0 < penalty < np.inf):
        raise ValueError('invalid calibration data')
    y = masses / masses.sum()
    w = y.sum(axis=1)
    coef = np.zeros((x.shape[1],2))
    def loss(c):
        return float(-np.sum(y*np.log(np.maximum(probabilities(x,c),1.e-300)))
                     + penalty * (c**2).sum()/2)
    for it in range(25):
        p = probabilities(x,coef)[:,:2]
        gradient = x.T @ (w[:,None]*p-y[:,:2]) + penalty*coef
        if np.max(np.abs(gradient)) < 1.e-10:
            break
        hessian = np.block([[x.T @ (x*(w*p[:,i]*((i==j)-p[:,j]))[:,None])
                             for j in range(2)] for i in range(2)])
        hessian += penalty*np.eye(len(hessian))
        step = np.linalg.solve(hessian,gradient.T.flatten()).reshape(2,-1).T
        before = loss(coef)
        for power in range(32):
            trial = coef - step/(2**power)
            if loss(trial)<before:
                coef = trial
                break
        else:
            break
    return coef, dict(iterations=it+1, loss=loss(coef),
                      residual=float(np.max(np.abs(x.T @ (
                          w[:,None]*probabilities(x,coef)[:,:2]-y[:,:2])+penalty*coef))))
