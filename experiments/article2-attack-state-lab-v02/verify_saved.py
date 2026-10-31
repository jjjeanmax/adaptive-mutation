#!/usr/bin/env python3
"""Verify saved P0/P1 traces without collecting data or fitting any model."""
from __future__ import annotations
import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
import numpy as np
from scipy.special import softmax
from method import Observation, Settings, windows, labels, replay, metrics, fuse


def load_obs(d):
    o=Observation(d['context'])
    for name in ('mean','scale','coef','intercept'):setattr(o,name,np.asarray(d[name],dtype=float))
    o.temperature=float(d['temperature'])
    return o


def verify(folder):
    root=Path(folder)
    models=json.loads((root/'models.json').read_text())
    env=json.loads((root/'environment.json').read_text())
    summary=json.loads((root/'summary.json').read_text())
    actual=hashlib.sha256((root/'models.json').read_bytes()).hexdigest()
    assert actual==summary['model_sha256'], 'Model file changed.'
    if models.get('code_revision')=='r05':
        freeze=json.loads((root/'freeze.json').read_text())
        assert freeze['model_sha256']==actual
        assert freeze['plan_sha256']==hashlib.sha256((root/'plan.json').read_bytes()).hexdigest()
        assert models['selected_horizon_s'] in models['context_grid_s']
        assert models['P1_settings']['horizon']==models['selected_horizon_s']
    checked_hashes=0
    for relative,digest in json.loads((root/'sha256.json').read_text()).items():
        assert hashlib.sha256((root/relative).read_bytes()).hexdigest()==digest,relative
        checked_hashes+=1
    plan=json.loads((root/'plan.json').read_text())
    families={}
    for p in plan:
        families.setdefault(p['family'],set()).add(p['split'])
    assert all(len(s)==1 for s in families.values()), 'Family crosses partitions.'
    runs={r['run_id']:r for r in (json.loads(p.read_text()) for p in (root/'runs').glob('*.json'))}
    train={p['run_id'] for p in plan if p['split']=='train'}
    val={p['run_id'] for p in plan if p['split']=='validation'}
    test={p['run_id'] for p in plan if p['split']=='test'}
    assert not (train&val or train&test or val&test)
    assert set(models['training_run_ids'])==train and set(models['validation_run_ids'])==val
    # A separate monotonic receipt time exists and is not earlier than the source event.
    for r in runs.values():
        assert all(e['received_s']>=e['occurred_s'] for e in r['events'])
        assert all(e['received_s']>=0 for e in r['events'])
    obs0=load_obs(models['base']);obs1=load_obs(models['context'])
    a=np.asarray(models['A0_global']);ca=np.asarray(models['A0_context']);cm=np.asarray(models['AM_context'])
    b=np.asarray(models['b0']);cb=np.asarray(models['b0_context'])
    for mat in [a,ca,cm]:np.testing.assert_allclose(mat.sum(axis=1),1,atol=1e-12)
    s0=Settings(**models['P0_settings']);s1=Settings(**models['P1_settings'])
    stored={}
    with (root/'prediction_traces.jsonl').open() as f:
        for line in f:
            t=json.loads(line);stored.setdefault((t['condition'],t['method'],t['run_id']),[]).append(t)
    trace_count=0;reproduced={}
    conditions=[('full',(),0),('no_auth',('auth',),0),('no_flow',('flow',),0),
                ('delay_0.15s',(),.15),('no_sources',('http','auth','flow'),0)]
    for condition,missing,delay in conditions:
        reproduced[condition]={}
        variants=[('B1',obs0,a,a,b,s0),('P0',obs0,a,a,b,s0),
                  ('P1',obs1,ca,cm,cb,s1),('P1-fixedlambda',obs1,ca,cm,cb,s1)]
        if models.get('code_revision') in ('r04','r05'):
            variants.extend([('P1-reaction',obs1,a,a,b,Settings(**models['P1-reaction_settings'])),
                             ('P1-matrix',obs0,ca,cm,cb,Settings(**models['P1-matrix_settings'])),
                             ('P1-no-confirm',obs1,ca,cm,cb,dataclasses.replace(s1,confirmations=1))])
        if models.get('code_revision')=='r05':
            variants.append(('P1-completeness',obs1,ca,cm,cb,s1))
        for name,o,a0,am,b0,s in variants:
            yy=[];allout=[]
            for rid in sorted(test):
                r=runs[rid]
                rows=windows(r,env['arguments']['window'],s.horizon,missing,delay)
                out=replay(rows,o,a0,am,b0,s,name)
                if condition=='full' and name in ('P0','P1') and r.get('online'):
                    assert rows==r['online']['features'], 'Online/replay feature mismatch.'
                    live=r['online']['methods'][name]
                    assert [o['prediction'] for o in out]==[o['prediction'] for o in live]
                    assert all(o['decision_online_s']>=o['end_s'] for o in live)
                old=stored[(condition,name,rid)]
                assert len(out)==len(old)
                for x,y in zip(out,old):
                    assert x['prediction']==y['prediction']
                    for key in ('b','prior','p_obs','scores','lambda','d'):
                        np.testing.assert_allclose(x[key],y[key],rtol=1e-10,atol=1e-10)
                    if name!='B1':
                        expected=fuse(np.array(x['prior']),np.array(x['p_obs']),x['lambda']) if x['d']>0 else x['prior']
                        np.testing.assert_allclose(x['b'],expected,atol=1e-12)
                    trace_count+=1
                yy.extend(labels(r,rows));allout.extend(out)
            m=metrics(yy,allout)
            for key in ('accuracy','macro_f1','brier','unknown_fraction'):
                np.testing.assert_allclose(m[key],summary['metrics'][condition]['methods'][name][key],atol=1e-12)
            reproduced[condition][name]={k:m[k] for k in ('accuracy','macro_f1','brier','unknown_fraction')}
    result={'checked_input_files':checked_hashes,'reproduced_trace_rows':trace_count,
            'families_disjoint':True,'predictions_and_formula_values_reproduced':True,
            'timing_note':'Computation times vary and are not checked for bitwise equality.',
            'metrics':reproduced}
    print(json.dumps(result,indent=2))
    return result

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('folder')
    verify(parser.parse_args().folder)
