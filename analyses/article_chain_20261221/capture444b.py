"""Organization holdout calibration on GUIDE v2. No event or model export.

Reads the pinned archive in memory. Individual estimates stay in RAM until
the forecast digest is recorded in Git. --verify checks an existing result.
"""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import groupby
from pathlib import Path
import gc
import json
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture393d import (GRADE, KEY, LABELS, SOURCE, fetch, first, git, grades, np,
                         pl, require, save, table)
from capture400 import inputs
from capture420 import USER, missing_accounts, observations
from phase_case_balance441 import profile
from phase_group_balance441 import Groups
from phase_case_calibration444 import levels, features, fit, probabilities, transform
from score444b import evaluate

SEAL, SCORED = 'seal444b.json', 'results444b.json'


def fit_models(train,dummy):
    grouped,meta,audit,history = observations(train,dummy,False)
    meta = meta.join(grades(train),on=KEY).sort(KEY)
    train_orgs = set(meta['OrgId'])
    fitted, models, optim = [],[],[]
    for clean in (False,True):
        group = Groups(3)
        count = Counter()
        for row,batch in inputs(history,grouped,meta):
            if not row[4] or clean and row[3]:
                continue
            label = LABELS.index(row[4])
            count[row[0]] += 1
            for alert, (_,_,states) in batch:
                group.add(row[0],profile(alert, states[0]),label,1/len(batch))
        fitted.append(sum(count.values()))
        # Reduce per-organization counts to (fold,profile) only after
        # giving each case total weight one within its own organization.
        by_fold = [defaultdict(lambda:[0.,0.,0.]) for _ in range(4)]
        for row,batch in inputs(history,grouped,meta):
            if not row[4] or clean and row[3]:
                continue
            org = row[0]
            idx = LABELS.index(row[4])
            for alert, (_,_,states) in batch:
                by_fold[org%4][profile(alert,states[0])][idx] += 1/(len(batch)*count[org])
        paths, weights = [],[]
        for fold,rows in enumerate(by_fold):
            refs = levels(group,fold)
            for key, counts in sorted(rows.items(), key=lambda x:repr(x[0])):
                paths.append(features(refs,key))
                weights.append(counts)
            del refs
        x = transform(paths)
        y = np.array(weights)
        require(abs(y.sum()-len(count))<1.e-7,'organization mass')
        idx = [0,-2,-1]
        simple,b = fit(x[:,idx],y)
        full,c = fit(x,y)
        optim.append(dict(groups=len(count),patterns=len(x),simple=b,full=c))
        models.append((levels(group),simple,full))
        del group, by_fold, paths, weights, x, y
        gc.collect()
    return train_orgs,models,fitted,audit,optim


def collect(archive):
    train = table(archive,'train',SOURCE+[USER,GRADE]).filter(pl.col('OrgId')%5!=0)
    dummy = missing_accounts(train)
    train_orgs,models,fitted,training,optim = fit_models(train,dummy)
    del train
    gc.collect()
    prior = json.loads(git('show','HEAD:./seal420.json'))
    require(fitted==prior['inputs']['fitted'] and training==prior['inputs']['train'],'training')
    print('training totals',fitted,flush=True)
    test = table(archive,'test',SOURCE+[USER]).filter(pl.col('OrgId')%5==0)
    group,meta,held,history = observations(test,dummy,True)
    require(not train_orgs.intersection(meta['OrgId']) and held==prior['inputs']['held'],'holdout')
    del test
    gc.collect()
    signs, keys = [], []
    h = sha256()
    for i,(_,batch) in enumerate(inputs(history,group,meta)):
        (a,(sec,user,states)), = batch
        require(a.keys()[3] and (user is None)==(states[0] is None),'current profile')
        signs.append((a.keys()[3],user,sec,states[0]))
        h.update(json.dumps((a.keys()[3],user,sec,states),separators=(',',':')).encode('ascii')+b'\n')
        keys.append(tuple(profile(a,st) for st in states))
    x = np.empty((2,meta.height,3,3,3),dtype='<f8')
    for j,(table_j,simple,full) in enumerate(models):
        for r in range(3):
            p = np.array([features(table_j,key[r]) for key in keys])
            z = transform(p)
            x[j,:,r,0,:] = p[:,-1,:]
            x[j,:,r,1,:] = probabilities(z[:,[0,-2,-1]],simple)
            x[j,:,r,2,:] = probabilities(z,full)
    require(np.isfinite(x).all() and (x>=0).all() and (x<=1).all()
            and np.allclose(x.sum(axis=4),1,atol=1e-12,rtol=0),'probabilities')
    identities = sha256(meta.select(KEY).to_numpy().astype('<i8').tobytes()).hexdigest()
    matched = sha256(json.dumps(signs,separators=(',',':')).encode('ascii')).hexdigest()
    require(matched==prior['matched'] and identities==prior['keys'] and
            h.hexdigest()==prior['inputs']['inputs'],'reference cases')
    payload = dict(blocks=len(signs),observations=sha256(x.tobytes()).hexdigest(),
                   classes=list(LABELS),methods=['bounded','simple','hierarchy'],fit=optim,keys=identities,matched=matched,
                   fitted=fitted,inputs=h.hexdigest(),numpy=np.__version__,polars=pl.__version__)
    return meta,signs,x,payload


def main(verify):
    if not verify:
        require(not any((HERE/p).exists() for p in (SEAL,SCORED)),'no overwrite')
    files = ['PLAN444B.md','capture444b.py','score444b.py','seal420.json','results430.json',
             'capture420.py','capture400.py','capture393d.py','score393d.py','sealed208.json']
    files += ['../../experiments/article2-attack-state-lab-v02/'+v+'.py' for v in
              ('phase_case_calibration444','phase_group_balance441','phase_case_balance441','phase_case_specificity420','phase_case_specificity_fit420',
               'phase_case_profile')]
    for name in files:
        f = HERE/name
        path = f.resolve().relative_to(HERE.parents[1]).as_posix()
        require(f.read_bytes().replace(b'\r\n',b'\n') == git('show','HEAD:'+path),name)
    program = git('rev-parse','HEAD').decode().strip()
    with fetch() as archive:
        meta,signs,x,payload = collect(archive)
        if not verify:
            print(json.dumps(dict(program=program,**payload),separators=(',',':')),flush=True)
            for _ in range(1800):
                if (HERE/SEAL).exists() and git('ls-files',SEAL).strip():
                    import subprocess
                    r = subprocess.run(['git','show','HEAD:./'+SEAL],cwd=HERE,capture_output=True)
                    if r.returncode==0 and json.loads(r.stdout)==dict(program=program,**payload):
                        break
                time.sleep(1)
            else:
                raise TimeoutError('no matching seal')
        seal = json.loads(git('show','HEAD:./'+SEAL))
        require(all(seal[k]==v for k,v in payload.items()),'seal mismatch')
        labels = grades(table(archive,'test',KEY+[GRADE]).filter(pl.col('OrgId')%5==0))
        result = evaluate(meta,signs,x,labels)
        require(sha256(x.tobytes()).hexdigest()==seal['observations'],'forecasts changed')
        if verify:
            require(result==json.loads(git('show','HEAD:./'+SCORED)),'results changed')
        else:
            with (HERE/SCORED).open('x',encoding='utf8',newline='\n') as f:
                json.dump(result,f,sort_keys=True,separators=(',',':'),allow_nan=False)
                f.write('\n')
        print('verified' if verify else 'scored',meta.height,flush=True)


if __name__=='__main__':
    require(sys.argv[1:] in (['--collect'],['--verify']),'mode')
    main(sys.argv[1]=='--verify')
