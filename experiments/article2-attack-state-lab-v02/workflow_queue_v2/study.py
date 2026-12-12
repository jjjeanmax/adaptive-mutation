"""Fit on W-Q1 development groups with prospective causal peaks; blind fresh TEST."""
import argparse
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path

import numpy as np
from scipy.optimize import minimize_scalar
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from workflow_fd_v2.continuous_v1 import select_threshold
from workflow_queue_v1.dataset import PARTITIONS,digest,partition,read,registration
from workflow_queue_v1.study import with_support,write
from .runtime import BASE_SHA,CODES,CausalHistory,FIELDS,MAX_AGE_NS,PROFILE,SCHEDULE,load_model,positive_probability,require


MODEL='wq2-model.json'
POLICY='wq2-policy.json'
HERE=Path(__file__).parent
RULE=digest(HERE/'protocol.json')


def versioned_partition(root,split,truth=False):
    rows,absence,source_pin,span=partition(root,split,truth)
    target={r['tick_id']:r for r in rows}
    for i in PARTITIONS[split]:
        name=f'g{i:03d}'
        folder=root/name
        man=read(folder/'manifest.json')
        source=read(folder/'source.json',man['files']['source.json'])
        for s in source['sessions']:
            history=CausalHistory()
            seq=iter(s['samples'])
            pending=next(seq,None)
            last_slot=-1
            for tick in s['ticks']:
                while pending is not None and pending['received_ns']<tick:
                    slot=pending['slot']
                    require(type(slot) is int and slot>last_slot,'invalid scheduled sample slot')
                    last_slot=slot
                    history.receive(pending)
                    pending=next(seq,None)
                features=history.at(tick)
                row=target[f'{name}/{s["sid"]}/{tick}']
                require((features is None)==(row['sample'] is None),'causal visibility mismatch')
                row['sample']=features
    pin=sha256((source_pin+RULE+digest(HERE/'runtime.py')).encode()).hexdigest()
    return rows,absence,pin,span


def vector(sample):
    return [v for k in FIELDS for v in (sample[k],1.)]


def prepare(development,output):
    root,output=Path(development),Path(output)
    require(not (output/MODEL).exists() and not (output/POLICY).exists(),'choose a new output directory')
    train,_,tp,ts=versioned_partition(root,'TRAIN',True)
    cal,_,cp,cs=versioned_partition(root,'CALIBRATION',True)
    policy,absent,pp,ps=versioned_partition(root,'POLICY',True)
    require(ts[1]<cs[0] and cs[1]<ps[0],'overlapping data parts')
    eligible=[r['sample'] for r in train if r['sample'] is not None]
    scale=StandardScaler().fit([vector(x) for x in eligible])
    model={'profile':PROFILE,'feature_names':FIELDS,'max_age_ns':MAX_AGE_NS,
           'TRAIN_dataset_sha256':tp,'CALIBRATION_dataset_sha256':cp,'feature_protocol_sha256':RULE,
           'registration_sha256':digest(root/'registration.json'),'development_run_id':read(root/'registration.json')['run_id'],
           'mean':scale.mean_.tolist(),'scale':scale.scale_.tolist(),'fitted_rows':len(eligible),
           'TRAIN_medians':[float(np.median([s[k] for s in eligible])) for k in FIELDS],
           'fit_library_versions':{name:version(name) for name in ('scikit-learn','scipy','numpy')},
           'fit':{'C':1.,'solver':'lbfgs','class_weight':None,'max_iter':3000,'tol':1e-8,
                  'temperature_bounds':[.2,8.],'temperature_tol':1e-8},
           'heads':{},'support':{},'train_prevalence':{}}
    sel={}
    for c in CODES:
        rows,cnt=with_support(train,c)
        val,vcnt=with_support(cal,c)
        model['support'][c]={'TRAIN':cnt,'CALIBRATION':vcnt}
        model['train_prevalence'][c]=cnt['positive_ticks']/len(rows)
        x=scale.transform([vector(r['sample']) for r in rows])
        fit=LogisticRegression(C=1.,max_iter=3000,tol=1e-8,solver='lbfgs').fit(x,[r['Y'][c] for r in rows])
        require(fit.n_iter_[0]<3000,'W-Q2 classifier failed to converge')
        logits=fit.decision_function(scale.transform([vector(r['sample']) for r in val]))
        y=np.array([r['Y'][c] for r in val])
        def loss(temp):
            return float(np.mean(np.logaddexp(0,logits/temp)-y*logits/temp))
        opt=minimize_scalar(loss,bounds=(.2,8.),method='bounded',options={'xatol':1e-8})
        require(opt.success,'W-Q2 calibration failed')
        model['heads'][c]={'coefficients':fit.coef_[0].tolist(),'intercept':float(fit.intercept_[0]),
                           'temperature':float(opt.x),'iterations':int(fit.n_iter_[0])}
        cells=[(r['session'],r['Y'][c],model['train_prevalence'][c] if r['sample'] is None else
                positive_probability(r['sample'],model,c)) for r in policy]
        sel[c]=select_threshold(cells,absent[c])
    output.mkdir(exist_ok=True,parents=True)
    model_pin=write(output/MODEL,model)
    art={'profile':PROFILE,'model_sha256':model_pin,'POLICY_dataset_sha256':pp,
         'registration_sha256':model['registration_sha256'],'feature_protocol_sha256':RULE,
         'runtime_sha256':digest(HERE/'runtime.py'),'base_runtime_sha256':BASE_SHA,
         'fit_sha256':digest(Path(__file__)),'policy_end_ns':ps[1],'selections':sel,
         'thresholds':{c:sel[c]['threshold'] for c in CODES}}
    return {'model_sha256':model_pin,'policy_sha256':write(output/POLICY,art),
            'runtime_sha256':art['runtime_sha256'],'base_runtime_sha256':BASE_SHA}


def predict(root,model_path,mpin,policy_path,ppin,output):
    root=Path(root)
    reg,_=registration(root)
    engine=load_model(model_path,mpin,policy_path,ppin)
    require(reg['run_id']!=engine.model['development_run_id'] and
            digest(root/'registration.json')!=engine.model['registration_sha256'],'independent TEST required')
    seal=read(root/'decision-seal.json')
    require((seal['test_registration_sha256'],seal['model_sha256'],seal['policy_sha256'],seal['runtime_sha256'])==
            (digest(root/'registration.json'),mpin,ppin,digest(HERE/'runtime.py')),'new TEST release seal')
    reference,_,pin,span=versioned_partition(root,'TEST',False)
    require(span[0]>engine.policy['policy_end_ns'],'TEST must follow development epoch on same boot')
    out={'profile':PROFILE,'mode':'causal_as_of_replay','run_id':reg['run_id'],'registration_sha256':
         digest(root/'registration.json'),'model_sha256':mpin,'policy_sha256':ppin,
         'source_dataset_sha256':pin,'source_sha256_by_group':{},'predictions':{}}
    for i in PARTITIONS['TEST']:
        name=f'g{i:03d}'
        src_path=root/name/'source.json'
        ss=read(src_path)
        out['source_sha256_by_group'][name]=digest(src_path)
        for s in ss['sessions']:
            bind=(reg['run_id'],i,s['sid'],reg['boot'],reg['clock'],s['pid'],s['pid_start'],s['origin_ns'])
            live=engine.enroll(bind,SCHEDULE)
            it=iter(s['samples'])
            nxt=next(it,None)
            for tick in s['ticks']:
                while nxt is not None and nxt['received_ns']<tick:
                    live.receive(bind,nxt)
                    nxt=next(it,None)
                answer=live.decide(tick)
                out['predictions'][answer.pop('tick_id')]=answer
    require(set(out['predictions'])=={r['tick_id'] for r in reference},'predictions do not cover original ticks')
    return {'predictions_sha256':write(Path(output),out),'ticks':len(reference)}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='operation',required=True)
    fit=sub.add_parser('prepare')
    fit.add_argument('development',type=Path)
    fit.add_argument('--output-dir',type=Path,required=True)
    test=sub.add_parser('predict')
    test.add_argument('root',type=Path)
    for name in ('model','model-sha','policy','policy-sha','output'):
        test.add_argument('--'+name,required=True)
    a=parser.parse_args()
    r=prepare(a.development,a.output_dir) if a.operation=='prepare' else predict(
        a.root,a.model,a.model_sha,a.policy,a.policy_sha,a.output)
    print(json.dumps(r))
