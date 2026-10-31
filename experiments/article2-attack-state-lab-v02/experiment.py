#!/usr/bin/env python3
"""Collect train/validation, freeze models, collect held-out test, then replay.

The output is an engineering verification on a provisioned HTTP fixture. It does
not establish detection of real compromise, real-time latency or P1 superiority.
Existing output directories are NEVER overwritten. No external target option exists.
"""
from __future__ import annotations
import argparse
import dataclasses
import hashlib
import itertools
import json
import os
import platform
import random
import subprocess
import shutil
import sys
import time
from pathlib import Path
import numpy as np
import scipy
import sklearn
from scipy.special import softmax
from method import (BASE, REACTION, GROUPS, K, Settings, Observation, Confirmation,
                    windows, labels, transition_fit, replay, metrics, transition_metrics)
from testbed import Testbed
from diagnostics import stages, transitions, coverage, mutation_coverage
from design import mutation_fraction, context_grid
from selection import observation_fit, choose_settings, selected_trial, require_partition
from online import OnlineObserver
from contracts import state_estimate


def write(path, obj):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(obj,ensure_ascii=False,indent=2,allow_nan=False)+'\n',encoding='utf-8')


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def git_revision():
    try:
        return subprocess.check_output(['git','rev-parse','HEAD'],stderr=subprocess.DEVNULL,text=True).strip()
    except (OSError,subprocess.CalledProcessError): return None


def plan(args):
    rows=[]; root=random.Random(args.seed)
    timing_rng=random.Random(args.seed+901357)
    for split,n in [('train',args.train_repeats),('validation',args.validation_repeats),('test',args.test_repeats)]:
        block=[]
        for scenario in range(6):
            for repetition in range(n):
                seed=root.randrange(1,2**30)
                family=f'{split}-S{scenario}-{repetition:03}'
                timing_seed=timing_rng.randrange(1,2**30)
                fraction,slot=mutation_fraction(timing_seed,repetition)
                duration=getattr(args,'duration',18.0)
                # Both modes in a family remain in the same partition.
                for mode in ('static','mutated'):
                    block.append({'run_id':family+'-'+mode,'family':family,'split':split,
                                  'scenario':scenario,'mode':mode,'seed':seed,
                                  'mutation_seed':timing_seed,'mutation_time_stratum':slot,
                                  'planned_mutation_s':fraction*duration if mode=='mutated' else None,
                                  'repeat_episodes':getattr(args,'repeat_episodes',False),
                                  'episode_rest_s':getattr(args,'episode_rest',.5)})
        root.shuffle(block);rows.extend(block)
    return rows


def collect(bed, rows, duration, folder, args, observer_factory=None):
    runs=[]
    for i,p in enumerate(rows):
        r=bed.run(p['scenario'],p['mode'],p['seed'],duration,p['run_id'],
                  args.stage_seconds,args.action_interval,observer_factory,
                  planned_mutation_s=p['planned_mutation_s'],
                  repeat_episodes=p['repeat_episodes'],episode_rest=p['episode_rest_s'])
        r.update({k:p[k] for k in ('split','family','mutation_seed','mutation_time_stratum')})
        write(folder/(p['run_id']+'.json'),r); runs.append(r)
        print(f"[{p['split']} {i+1}/{len(rows)}] {p['run_id']} events={len(r['events'])} "
              f"phases={len(r['truth'])} mutations={len(r['mutations'])}",flush=True)
    return runs


def sequences(runs, step, s, missing=(),delay=0):
    return [(windows(r,step,s.horizon,missing,delay), r) for r in runs]


def fit_hmm(runs,step,s,obs,a0,b0):
    # Supervised diagonal-Gaussian emissions. No Viterbi look-ahead or future observations.
    x=[];y=[]
    for w,r in sequences(runs,step,s):
        x.extend(obs.design(w)[:,:len(BASE)]);y.extend(labels(r,w))
    x=np.asarray(x); y=np.asarray(y)
    mean=np.stack([x[y==j].mean(axis=0) for j in range(K)])
    var=np.stack([x[y==j].var(axis=0)+.05 for j in range(K)])
    return {'means':mean,'variances':var,'a0':a0,'b0':b0}


def base_outputs(rows,obs,a0,b0,s,variant,hmm):
    b=b0.copy();gate=Confirmation(s);out=[]
    for w in rows:
        start=time.perf_counter();prior=b@a0
        if variant=='B0':
            z=w['z']
            j=5 if z[12]>1500 else 4 if z[11]>=2 else 3 if z[11]>0 else 2 if z[9]>0 else 1 if z[5]>=4 and z[1]>.3 else 0
            b=np.eye(K)[j] if w['d'] else prior
            q=j if w['d'] else -1
        else:
            xx=obs.design([w])[0,:len(BASE)]
            present=np.array(w['mask'])[GROUPS[:len(BASE)]].astype(bool)
            ll=-.5*np.sum((np.log(2*np.pi*hmm['variances'])+(xx-hmm['means'])**2/hmm['variances'])[:,present],axis=1)
            b=softmax(np.log(np.maximum(prior,1e-12))+ll) if w['d'] else prior
            q,_=gate.step(b,w['d'],w['end_s'])
        elapsed=time.perf_counter()-start
        out.append({'window':w['index'],'end_s':w['end_s'],
                    'decision_replay_s':w['end_s']+elapsed,'compute_ms':elapsed*1000,
                    'b':b.tolist(),'prediction':q,'d':w['d']})
    return out


def paired_interval(perrun, variant='P1', control='P0', B=300):
    """Exploratory paired family bootstrap, stratified by scenario, not by window."""
    groups={}
    for item in perrun:
        groups.setdefault(item['scenario'],{}).setdefault(item['family'],[]).append(item)
    if any(len(families)<2 for families in groups.values()):
        return {'low':None,'high':None,'replicates':0,
                'reason':'Fewer than two test families per scenario; no interval estimated.'}
    rng=np.random.default_rng(715)
    values=[]
    from sklearn.metrics import f1_score
    for _ in range(B):
        y=[];p=[];c=[]
        for families in groups.values():
            keys=list(families)
            for key in rng.choice(keys,size=len(keys),replace=True):
                for item in families[key]:
                    y.extend(item['y']);p.extend(item['predictions'][variant]);c.extend(item['predictions'][control])
        f=lambda x:f1_score(y,x,labels=list(range(K)),average='macro',zero_division=0)
        values.append(f(p)-f(c))
    return {'method':'paired_family_bootstrap_stratified_by_scenario','replicates':B,
            'low':float(np.quantile(values,.025)),'high':float(np.quantile(values,.975)),
            'warning':'Few families: exploratory interval, not a confirmatory significance test.'}


def run_experiment(args):
    out=Path(args.output)
    out.mkdir(parents=True,exist_ok=False)  # explicit protection of earlier logs
    source_dir=Path(__file__).parent
    sources={str(p.relative_to(source_dir)):sha(p) for p in source_dir.rglob('*')
             if p.is_file() and ('results' not in p.relative_to(source_dir).parts)
             and not set(p.relative_to(source_dir).parts)&{'.venv','__pycache__','.git'}
             and (p.suffix in ('.py','.txt','.yaml','.yml','.json','.md') or p.name=='Dockerfile')}
    for relative in sources:
        target=out/'source_snapshot'/relative;target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(source_dir/relative,target)
    planned=plan(args);write(out/'plan.json',planned)
    config={'protocol':'lab02_r05_development','lab_id':'lab02','article_id':'article2','code_revision':'r05','created_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
            'arguments':vars(args),'python':sys.version,'numpy':np.__version__,'scipy':scipy.__version__,
            'sklearn':sklearn.__version__,'platform':platform.platform(),'code_sha256':sources,
            'git_revision':git_revision(),'plan_sha256':sha(out/'plan.json'),
            'execution':'container_loopback_http' if Path('/.dockerenv').exists() else 'local_loopback_http',
            'docker_daemon_verified':False,
            'limits':['Provisioned sessions, not vulnerability exploitation.','HTTP servers run in one process.',
                      'Replay and live common-clock timing are separate; no distributed timing claim.',
                      'Finite-state synthetic actions; no claim of general attack-state recognition.']}
    # Container runtimes of the assistant also create /.dockerenv: do not label this as a verified Docker launch.
    write(out/'environment.json',config)
    base=Settings(horizon=args.context_seconds)
    bed=Testbed()
    try:
        train=collect(bed,[p for p in planned if p['split']=='train'],args.duration,out/'runs',args)
        val=collect(bed,[p for p in planned if p['split']=='validation'],args.duration,out/'runs',args)
        trainseq=[(w,labels(r,w)) for w,r in sequences(train,args.window,base)]
        a0,_,b0,_=transition_fit(trainseq,base,False)
        o0=observation_fit(train,val,args.window,base,False)
        s0,tune0=choose_settings(o0,a0,a0,b0,val,args.window,base,'P0')
        candidates=[];best=None
        for horizon in args.context_grid:
            candidate_base=dataclasses.replace(base,horizon=horizon)
            seq=[(w,labels(r,w)) for w,r in sequences(train,args.window,candidate_base)]
            x0,xm,xb,fb=transition_fit(seq,candidate_base,True)
            obs=observation_fit(train,val,args.window,candidate_base,True)
            setting,trials=choose_settings(obs,x0,xm,xb,val,args.window,candidate_base,'P1')
            score=tuple(selected_trial(trials)['selection_score'])
            candidates.append({'horizon_s':horizon,'selection_score':list(score),
                               'settings':dataclasses.asdict(setting),'trials':trials,
                               'training_coverage':mutation_coverage(train,args.window,candidate_base)})
            print('Validation context:',horizon,'seconds; score=',score,flush=True)
            if best is None or score>best[0]:
                best=(score,obs,setting,trials,x0,xm,xb,fb)
        _,o1,s1,tune1,ca0,cam,cb0,fallback=best
        # P0 ignores reaction/context; align its window metadata to selected H for audits.
        base=dataclasses.replace(base,horizon=s1.horizon)
        s0=dataclasses.replace(s0,horizon=s1.horizon)
        write(out/'context_search.json',{
            'selection_partition':'validation','test_used':False,
            'objective':'Mean Macro-F1 across full/no_auth/no_flow; then Brier and refusals',
            'selected_horizon_s':s1.horizon,'candidates':candidates,
            'budget':{'P0_settings':16,'P1_settings_per_horizon':16,
                      'horizon_candidates':len(args.context_grid)},
            'limitation':'Context is an extra tuned parameter for P1; budgets are disclosed, not claimed identical.'})
        sr,tuner=choose_settings(o1,a0,a0,b0,val,args.window,base,'P1-reaction')
        sm,tunem=choose_settings(o0,ca0,cam,cb0,val,args.window,base,'P1-matrix')
        write(out/'validation_search.json',{'P0':tune0,'P1':tune1,
                                         'P1-reaction':tuner,'P1-matrix':tunem})
        hmm=fit_hmm(train,args.window,base,o0,a0,b0)
        models={'lab_id':'lab02','code_revision':'r05','schema_version':1,'base':o0.export(),'context':o1.export(),'A0_global':a0.tolist(),
                'A0_context':ca0.tolist(),'AM_context':cam.tolist(),'b0':b0.tolist(),
                'b0_context':cb0.tolist(),'context_fallback_rows':fallback,
                'P0_settings':dataclasses.asdict(s0),'P1_settings':dataclasses.asdict(s1),
                'P1-reaction_settings':dataclasses.asdict(sr),'P1-matrix_settings':dataclasses.asdict(sm),
                'context_grid_s':args.context_grid,'selected_horizon_s':base.horizon,
                'selection_objective':'Mean validation Macro-F1 full/no_auth/no_flow',
                'gaussian_hmm':{k:v.tolist() for k,v in hmm.items()},
                'frozen_before_test_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
                'training_run_ids':[r['run_id'] for r in train],'validation_run_ids':[r['run_id'] for r in val]}
        write(out/'models.json',models);frozen_hash=sha(out/'models.json')
        write(out/'freeze.json',{'model_sha256':frozen_hash,'plan_sha256':sha(out/'plan.json'),
                                'created_before_test':True,'test_collected':False,
                                'training_ids':models['training_run_ids'],
                                'validation_ids':models['validation_run_ids']})
        print('Models frozen; beginning held-out test acquisition.',flush=True)
        factory=(lambda snap,clock,duration:OnlineObserver(snap,clock,duration,models,args.window)) if args.online else None
        test=collect(bed,[p for p in planned if p['split']=='test'],args.duration,out/'runs',args,factory)
    finally: bed.close()
    if sha(out/'models.json') != frozen_hash: raise RuntimeError('Frozen model changed.')
    names=['B0','B1','B2','P0','P1','P1-fixedlambda','P1-reaction','P1-matrix','P1-no-confirm','P1-completeness']
    summary={};perrun=[];alltraces=[]
    for condition,missing,delay in [('full',(),0),('no_auth',('auth',),0),('no_flow',('flow',),0),
                                     ('delay_0.15s',(),.15),('no_sources',('http','auth','flow'),0)]:
        yy=[];ctxflags=[];allout={n:[] for n in names};trans={n:[] for n in names}
        for w,r in sequences(test,args.window,base,missing,delay):
            y=labels(r,w);yy.extend(y);ctxflags.extend(bool(row['context']) for row in w)
            outputs={
                'B0':base_outputs(w,o0,a0,b0,s0,'B0',hmm),
                'B1':replay(w,o0,a0,a0,b0,s0,'B1'),
                'B2':base_outputs(w,o0,a0,b0,s0,'B2',hmm),
                'P0':replay(w,o0,a0,a0,b0,s0,'P0'),
                'P1':replay(w,o1,ca0,cam,cb0,s1,'P1'),
                'P1-fixedlambda':replay(w,o1,ca0,cam,cb0,s1,'P1-fixedlambda'),
                'P1-reaction':replay(w,o1,a0,a0,b0,sr,'P1-reaction'),
                'P1-matrix':replay(w,o0,ca0,cam,cb0,sm,'P1-matrix'),
                'P1-no-confirm':replay(w,o1,ca0,cam,cb0,dataclasses.replace(s1,confirmations=1),'P1-no-confirm'),
                'P1-completeness':replay(w,o1,ca0,cam,cb0,s1,'P1-completeness')}
            for name in ('P0','P1','P1-reaction','P1-matrix'):
                write(out/'diagnostics'/condition/(r['run_id']+'-'+name+'.json'),stages(y,outputs[name]))
            if condition=='full' and r.get('online'):
                if r['online']['features'] != w:
                    raise RuntimeError('Online and final replay features differ; do not report these results.')
                for name in ('P0','P1'):
                    live=r['online']['methods'][name]
                    if [x['prediction'] for x in live] != [x['prediction'] for x in outputs[name]]:
                        raise RuntimeError('Online decisions do not match causal replay.')
                write(out/'online_metrics'/(r['run_id']+'.json'),{
                    n:{'classification':metrics(y,r['online']['methods'][n]),
                       'transitions':transitions(r,r['online']['methods'][n],base.detection_horizon,'online')}
                    for n in ('P0','P1')})
            for n,oo in outputs.items():
                allout[n].extend(oo)
                tm=transitions(r,oo,base.detection_horizon,'replay');trans[n].append(tm)
                for i,row in enumerate(oo):
                    alltraces.append({'run_id':r['run_id'],'condition':condition,'method':n,**row})
            if condition=='full':
                for name in ('P0','P1'):
                    timing='online' if r.get('online') else 'replay'
                    used=r['online']['methods'][name] if r.get('online') else outputs[name]
                    write(out/'state_estimates'/(r['run_id']+'-'+name+'.json'),
                          [state_estimate(r['run_id'],o,frozen_hash,timing) for o in used])
                perrun.append({'run_id':r['run_id'],'family':r['family'],'scenario':r['scenario'],
                               'mode':r['mode'],'y':y.tolist(),
                               'predictions':{n:[o['prediction'] for o in oo] for n,oo in outputs.items()}})
            write(out/'features'/condition/(r['run_id']+'.json'),w)
            # Ground truth is a separate file and is never passed into replay().
            if condition=='full': write(out/'labels'/(r['run_id']+'.json'),y.tolist())
        data={n:metrics(yy,allout[n]) for n in names}
        for n in names:
            trs=trans[n];delays=[x['delay_s'] for t in trs for x in t['matched'] if x['delay_s'] is not None]
            total=sum(t['truth_transitions'] for t in trs)
            data[n].update({'true_transitions':total,'missed_transitions':sum(t['missed'] for t in trs),
                            'false_transitions':sum(t['false_transitions'] for t in trs),
                            'right_censored':sum(t['right_censored'] for t in trs),
                            'no_window_opportunity':sum(t['no_window_opportunity'] for t in trs),
                            'median_delay_replay_s':float(np.median(delays)) if delays else None})
        paired=[]
        for a,b in zip(trans['P0'],trans['P1']):
            for u,v in zip(a['matched'],b['matched']):
                if u['delay_s'] is not None and v['delay_s'] is not None:
                    paired.append((u['delay_s'],v['delay_s']))
        delta_t=float(np.median([a for a,b in paired])-np.median([b for a,b in paired])) if paired else None
        context_metrics={}
        for group,flag in [('context',True),('outside_context',False)]:
            indices=[i for i,x in enumerate(ctxflags) if x==flag]
            context_metrics[group]={'windows':len(indices),
                'class_windows':np.bincount([yy[i] for i in indices],minlength=K).tolist(),
                'methods':{n:metrics([yy[i] for i in indices],[allout[n][i] for i in indices])
                           for n in names} if indices else None,
                'note':'Secondary subset metrics; fixed six-state Macro-F1, all samples retained.'}
        summary[condition]={'methods':data,'context_subsets':context_metrics,'delta_macro_f1_P1_minus_P0':data['P1']['macro_f1']-data['P0']['macro_f1'],
                            'delta_median_delay_replay_P0_minus_P1':delta_t,'common_detected_transitions':len(paired),
                            'simulated_delivery_delay_s':delay,'disabled_sources':list(missing)}
    with (out/'prediction_traces.jsonl').open('w') as f:
        for row in alltraces: f.write(json.dumps(row,allow_nan=False)+'\n')
    fullruns=train+val+test
    http=sum(e['source']=='http' for r in fullruns for e in r['events'])
    legit=[c for r in fullruns for c in r['clients'] if c['actor']=='legit']
    report={'purpose':'development_check_not_confirmatory','lab_id':'lab02','code_revision':'r05','run_counts':{'train':len(train),'validation':len(val),'test':len(test)},
            'http_events':http,'all_telemetry_events':sum(len(r['events']) for r in fullruns),
            'mutations':sum(len(r['mutations']) for r in fullruns),
            'legit_requests':len(legit),'legit_2xx':sum(200<=c['status']<300 for c in legit),
            'legit_error_definition':'Includes deliberate invalid-password and invalid-path controls; not an SLA estimate.',
            'model_sha256':frozen_hash,'online_enabled':args.online,
            'coverage':{key:coverage(rs,args.window,windows,labels,base) for key,rs in [('train',train),('validation',val),('test',test)]},'context_fallback_rows':fallback,
            'metrics':summary,'exploratory_delta_f1_interval':paired_interval(perrun),
            'note':'Do not equate a favorable result on this fixture with novelty or superiority on real attacks.'}
    # This audit cannot influence acquisition or selection: every planned run is retained.
    write(out/'context_coverage.json',{
        split:mutation_coverage(runs,args.window,base)
        for split,runs in [('train',train),('validation',val),('test',test)]})
    report['selected_horizon_s']=base.horizon
    report['selected_weight_rules']={'P0':s0.weight_rule,'P1':s1.weight_rule}
    write(out/'summary.json',report)
    write(out/'paired_predictions.json',perrun)
    write(out/'sha256.json',{str(p.relative_to(out)):sha(p) for p in out.rglob('*') if p.is_file() and p.name!='sha256.json'})
    print(json.dumps({'output':str(out),'run_counts':report['run_counts'],
                      'full':summary['full'],'warning':report['note']},indent=2),flush=True)
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',required=True,help='New output directory; existing directories are rejected.')
    p.add_argument('--train-repeats',type=int,default=3)
    p.add_argument('--validation-repeats',type=int,default=1)
    p.add_argument('--test-repeats',type=int,default=2)
    p.add_argument('--duration',type=float,default=24.0)
    p.add_argument('--stage-seconds',type=float,default=2.0)
    p.add_argument('--action-interval',type=float,default=.08)
    p.add_argument('--online',action='store_true',help='Measure P0/P1 during test acquisition on the common clock.')
    p.add_argument('--window',type=float,default=.2)
    p.add_argument('--context-seconds',type=float,default=1.0,
                   help='Default horizon when --context-grid is omitted.')
    p.add_argument('--context-grid',type=context_grid,default=None,
                   help='Predeclared candidates, e.g. 1,2,4; chosen on validation only.')
    p.add_argument('--repeat-episodes',action='store_true')
    p.add_argument('--episode-rest',type=float,default=.5)
    p.add_argument('--plan-only',action='store_true',help='Write a fixed plan without network requests or fitting.')
    p.add_argument('--seed',type=int,default=952106)
    args=p.parse_args()
    if args.context_grid is None: args.context_grid=[args.context_seconds]
    if (min(args.train_repeats,args.validation_repeats,args.test_repeats)<1
            or not all(np.isfinite(x) for x in (args.duration,args.window,args.context_seconds,args.stage_seconds,args.action_interval,args.episode_rest))
            or args.duration<1 or not 0<args.window<args.duration
            or args.stage_seconds<3*args.window or args.action_interval<=0 or args.context_seconds<=0 or args.episode_rest<=0
            or any(h>=args.duration for h in args.context_grid)):
        p.error('Positive repeats/timings; duration >= 1; window < duration; stage-seconds >= 3*window required.')
    if args.plan_only:
        output=Path(args.output);output.mkdir(parents=True,exist_ok=False)
        write(output/'plan.json',plan(args))
        write(output/'protocol.json',{'arguments':vars(args),'purpose':'planned_not_executed'})
        print(json.dumps({'planned_runs':len(plan(args)),'execution':False,'output':str(output)}))
        return
    run_experiment(args)

if __name__=='__main__': main()
