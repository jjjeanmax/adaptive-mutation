"""Fit W-Q1, seal its policy, then reproduce all enrolled binary TEST decisions."""
import argparse
from importlib.metadata import version
import json
from pathlib import Path

import numpy as np
from scipy.optimize import minimize_scalar
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from .dataset import PARTITIONS,digest,partition,read,registration
from .runtime import CODES,FIELDS,MAX_AGE_NS,PROFILE,SCHEDULE,load_model,positive_probability,require
from workflow_fd_v2.continuous_v1 import select_threshold


MODEL='wq1-model.json'
POLICY='wq1-policy.json'


def write(path,value):
    with path.open('x',encoding='utf-8',newline='\n') as f:
        json.dump(value,f,sort_keys=True,allow_nan=False)
        f.write('\n')
    return digest(path)


def with_support(rows,code):
    chosen=[r for r in rows if r['sample'] is not None and r['Y'][code] is not None]
    counts={}
    for val,key in ((1,'positive'),(0,'negative')):
        entries=[r for r in chosen if r['Y'][code]==val]
        groups={r['group'] for r in entries}
        require(len(entries)>=5 and len(groups)>=5,'under-supported class on TRAIN or CALIBRATION')
        counts[key+'_ticks'],counts[key+'_groups']=len(entries),len(groups)
    return chosen,counts


def vector(sample):
    return [v for k in FIELDS for v in (sample[k],1.)]


def prepare(root,output):
    root,output=Path(root),Path(output)
    require(not (root/'g032').exists(),'formal fit must precede new TEST acquisition')
    require(not (output/MODEL).exists() and not (output/POLICY).exists(),'model/policy already exist')
    train,_,train_pin,tspan=partition(root,'TRAIN',True)
    cal,_,cal_pin,cspan=partition(root,'CALIBRATION',True)
    policy,absent,policy_pin,pspan=partition(root,'POLICY',True)
    require(tspan[1]<cspan[0] and cspan[1]<pspan[0],'data partitions overlap')
    elig=[r for r in train if r['sample'] is not None]
    scaler=StandardScaler().fit([vector(r['sample']) for r in elig])
    model={'profile':PROFILE,'feature_names':FIELDS,'max_age_ns':MAX_AGE_NS,
           'fit_library_versions':{name:version(name) for name in ('scikit-learn','scipy','numpy')},
           'TRAIN_dataset_sha256':train_pin,'CALIBRATION_dataset_sha256':cal_pin,
           'registration_sha256':digest(root/'registration.json'),'artifact_scope':'instrumented ordinary service',
           'TRAIN_medians':[float(np.median([r['sample'][k] for r in elig])) for k in FIELDS],
           'mask_representation':'each feature value followed by availability; invalid snapshot uses TRAIN prevalence',
           'mean':scaler.mean_.tolist(),'scale':scaler.scale_.tolist(),'fitted_rows':len(elig),
           'train_prevalence':{},'support':{},'heads':{},'fit':{'C':1.,'solver':'lbfgs',
           'class_weight':None,'max_iter':3000,'tol':1e-8,'temperature_bounds':[.2,8.],'temperature_tol':1e-8}}
    for c in CODES:
        t,count=with_support(train,c)
        calrows,calcount=with_support(cal,c)
        model['support'][c]={'TRAIN':count,'CALIBRATION':calcount}
        model['train_prevalence'][c]=count['positive_ticks']/len(t)
        y=np.array([r['Y'][c] for r in t])
        x=scaler.transform([vector(r['sample']) for r in t])
        lr=LogisticRegression(C=1.,class_weight=None,max_iter=3000,tol=1e-8,solver='lbfgs').fit(x,y)
        require(lr.n_iter_[0]<3000,'classifier failed to converge')
        scores=lr.decision_function(scaler.transform([vector(r['sample']) for r in calrows]))
        actual=np.asarray([r['Y'][c] for r in calrows])
        def loss(temp):
            return float(np.mean(np.logaddexp(0,scores/temp)-actual*scores/temp))
        fit=minimize_scalar(loss,bounds=(.2,8.),method='bounded',options={'xatol':1e-8})
        require(fit.success,'CAL temperature optimization failure')
        model['heads'][c]={'coefficients':lr.coef_[0].tolist(),'intercept':float(lr.intercept_[0]),
                           'temperature':float(fit.x),'iterations':int(lr.n_iter_[0])}
    selections={}
    for c in CODES:
        cells=[(r['session'],r['Y'][c],(model['train_prevalence'][c] if r['sample'] is None else
                                        positive_probability(r['sample'],model,c))) for r in policy]
        selections[c]=select_threshold(cells,absent[c])
    output.mkdir(exist_ok=True,parents=True)
    model_sha=write(output/MODEL,model)
    policy_art={'profile':PROFILE,'model_sha256':model_sha,'POLICY_dataset_sha256':policy_pin,
                'registration_sha256':model['registration_sha256'],'policy_end_ns':pspan[1],
                'runtime_sha256':digest(Path(__file__).with_name('runtime.py')),
                'fit_sha256':digest(Path(__file__)),'admission_sha256':digest(Path(__file__).with_name('dataset.py')),
                'threshold_selection_sha256':digest(Path(__file__).parents[1]/'workflow_fd_v2'/'continuous_v1.py'),
                'thresholds':{c:selections[c]['threshold'] for c in CODES},'selections':selections}
    psha=write(output/POLICY,policy_art)
    return {'model_sha256':model_sha,'policy_sha256':psha,'runtime_sha256':policy_art['runtime_sha256']}


def predict(root,model_path,model_sha,policy_path,policy_sha,output):
    root=Path(root)
    engine=load_model(model_path,model_sha,policy_path,policy_sha)
    reg,groups=registration(root)
    require(engine.policy['registration_sha256']==digest(root/'registration.json'),'unregistered test cohort')
    rows,_,pin,span=partition(root,'TEST',False)
    require(engine.policy['policy_end_ns']<span[0],'TEST overlaps policy capture')
    out={'profile':PROFILE,'mode':'causal_as_of_replay','run_id':reg['run_id'],'registration_sha256':
         digest(root/'registration.json'),'model_sha256':model_sha,'policy_sha256':policy_sha,
         'source_dataset_sha256':pin,'source_sha256_by_group':{},'predictions':{}}
    for i in PARTITIONS['TEST']:
        name=f'g{i:03d}'
        src_path=root/name/'source.json'
        ss=read(src_path)
        out['source_sha256_by_group'][name]=digest(src_path)
        for s in ss['sessions']:
            bind=(reg['run_id'],i,s['sid'],reg['boot'],reg['clock'],s['pid'],s['pid_start'],s['origin_ns'])
            live=engine.enroll(bind,SCHEDULE)
            obs=iter(s['samples'])
            nxt=next(obs,None)
            for tick in s['ticks']:
                while nxt is not None and nxt['received_ns']<tick:
                    live.receive(bind,nxt)
                    nxt=next(obs,None)
                ans=live.decide(tick)
                out['predictions'][ans.pop('tick_id')]=ans
    require({r['tick_id'] for r in rows}==out['predictions'].keys(),'TEST prediction inventory')
    return {'predictions_sha256':write(Path(output),out),'ticks':len(rows)}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    prep=sub.add_parser('prepare')
    prep.add_argument('root',type=Path)
    prep.add_argument('--output-dir',type=Path,required=True)
    pred=sub.add_parser('predict')
    pred.add_argument('root',type=Path)
    for option in ('model','model-sha','policy','policy-sha','output'):
        pred.add_argument('--'+option,required=True)
    a=parser.parse_args()
    result=(prepare(a.root,a.output_dir) if a.action=='prepare' else
            predict(a.root,a.model,a.model_sha,a.policy,a.policy_sha,a.output))
    print(json.dumps(result))
