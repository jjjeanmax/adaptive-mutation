"""Versioned interfaces between the dissertation stages; not a defense controller."""
from __future__ import annotations
import math

LAB_ID='lab02'
ARTICLE_ID='article2'
REVISION='r05'
SCHEMA_VERSION=1


def state_estimate(run_id, row, model_sha256, timing='online'):
    """A consumer receives uncertainty and time, never a fabricated compromise flag."""
    if timing not in ('online','replay'): raise ValueError('Invalid timing mode.')
    b=row['b'];q=int(row['prediction']);d=float(row['d'])
    if len(b)!=6 or not all(math.isfinite(x) and x>=0 for x in b) or abs(sum(b)-1)>1e-8:
        raise ValueError('b must be a normalized six-state vector.')
    if q not in (-1,0,1,2,3,4,5) or not 0<=d<=1 or (d==0 and q!=-1):
        raise ValueError('Invalid decision/availability.')
    if len(model_sha256)!=64 or any(c not in '0123456789abcdef' for c in model_sha256):
        raise ValueError('Expected SHA-256 hex digest.')
    t=row['decision_'+timing+'_s']
    if not math.isfinite(t) or t<row['end_s']: raise ValueError('Decision precedes window closure.')
    last=row.get('last_supported_s')
    return {'schema_version':SCHEMA_VERSION,'lab_id':LAB_ID,'article_id':ARTICLE_ID,
            'code_revision':REVISION,'run_id':run_id,'window_index':row['window'],
            'window_end_s':row['end_s'],'decision_s':t,'timing':timing,
            'clock_domain':'run_relative_common_monotonic',
            'q_hat':None if q<0 else q,'b':list(b),'d':d,'unknown':q<0,
            'last_supported_age_s':None if last is None else max(0,t-last),
            'model_sha256':model_sha256,
            'meaning':'Estimated controlled activity state; not proof of compromise.'}
