"""433. Retrospective online adjustment using unlabeled, earlier alerts only."""
from collections import Counter, defaultdict, deque
import gc
from hashlib import sha256
from itertools import groupby
from math import fsum
import json
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture393d import GRADE, KEY, LABELS, SOURCE, fetch, first, git, grades, np, pl, require, save, table
from capture400 import inputs
from capture420 import AK, USER, missing_accounts, observations
from phase_case_specificity_fit420 import Fit, FULL, bucket
from phase_case_specificity420 import Specificity
from phase_case_profile import Alert, MASS
from phase_prior_stream433 import Mixture
from score433 import NAMES, evaluate

SEAL = 'seal433.json'
SCORED = 'results433.json'


def base_prob(model, a, counts):
    """First two layers of 420, skipping the unused hypergeometric test."""
    p = model.base.predict_alert(a)[FULL]
    base = a.keys()[3]
    if base is None or counts is None:
        return p
    _,u,d,x = counts
    flag = (u>0,d>0,x>0)
    chain = ((base,flag),(base,flag,tuple(map(bucket,counts))))
    for layer,key in zip(model.layers[:2],chain,strict=True):
        row = layer.get(key)
        if row is not None:
            total = fsum(row)+MASS
            p = tuple((v+MASS*q)/total for v,q in zip(row,p,strict=True))
    return p


def queues(orgrows, models, audit):
    """No case assignment is passed into this loop. Emit before ingestion."""
    contexts = (Specificity(), Specificity(omit_period=5), Specificity(lag=86400))
    lines = [tuple(Mixture(m.base.prior) for _ in contexts) for m in models]
    naive = [np.array(m.base.prior)*32 for m in models]
    delayed = deque()
    for pos,(sec,entries) in enumerate(groupby(orgrows,key=lambda r:r[1])):
        cohort = list(entries)
        evidence = tuple((d,u) for _,_,_,_,d,_,_,u in cohort)
        states = [ctx.before(sec,evidence) for ctx in contexts]
        while delayed and delayed[0][0]<sec:
            _,items = delayed.popleft()
            for group,probs in zip(lines,items,strict=True):
                group[2].observe(probs)
        audit['cohorts'] += 1
        audit['tied_alerts'] += len(cohort) if len(cohort)>1 else 0
        audit['skipped_in_loss'] += len(cohort) if pos%5==0 else 0
        posts = [[[] for _ in contexts] for m in models]
        for j,(_,_,ticket,c,d,entity,roles,user) in enumerate(cohort):
            a = Alert(c,d,tuple(sorted({(k,v) for k,v in zip(entity,roles,strict=True) if k and v})))
            current = tuple(state[j] for state in states)
            raw = [tuple(base_prob(m,a,v) for v in current) for m in models]
            for box,layers in zip(posts,raw,strict=True):
                for slot,v in zip(box,layers,strict=True):
                    slot.append(v)
            yield ticket,sec,user,a,current,lines,naive,raw
        for model,bag,box in zip(lines,naive,posts,strict=True):
            model[0].observe(tuple(box[0]))
            if pos%5:
                model[1].observe(tuple(box[1]))
            bag += np.sum(box[0], axis=0)
        delayed.append((sec+86400,tuple(tuple(box[2]) for box in posts)))


def frequency(model, a, current, line, bag):
    full = model.base.predict_alert(a)[FULL]
    base = base_prob(model,a,current[0])
    loss, delay = (base_prob(model,a,v) for v in current[1:])
    once = np.asarray(base)*bag/np.array(model.base.prior)
    return (full,base,line[0].estimate(base),tuple(once/once.sum()),
            loss,line[1].estimate(loss),delay,line[2].estimate(delay))


def collect(archive):
    train = table(archive,'train',SOURCE+[USER,GRADE]).filter(pl.col('OrgId')%5!=0)
    dummy = missing_accounts(train)
    group,meta,training,history = observations(train,dummy,False)
    meta = meta.join(grades(train),on=KEY).sort(KEY)
    train_orgs = set(meta['OrgId'])
    del train
    gc.collect()
    fitted = [0,0]
    fit = [Fit(),Fit()]
    for row,batch in inputs(history,group,meta):
        if row[4]:
            data = [(a, v[2][0]) for a,v in batch]
            for j in range(2):
                if not j or not row[3]:
                    fit[j].add(data,row[4])
                    fitted[j] += 1
    models = [d.freeze() for d in fit]
    del fit, group, meta, history
    gc.collect()
    require(fitted==[599327,429359], 'training counts')
    print('training totals',fitted,flush=True)

    test = table(archive,'test',SOURCE+[USER]).filter(pl.col('OrgId')%5==0)
    group,meta,_,held = first(test.select(SOURCE))
    require(not train_orgs.intersection(meta['OrgId']) and meta.height==46650 and
            held['organizations']==889 and held['first_ties']==held['multi_time']==0,'holdout')
    who = pl.col(USER).filter(pl.col('EntityType')=='User')
    valid = who.is_not_null() & ~who.is_in(dummy)
    stream = (test.with_columns(pl.col('Timestamp').str.slice(0,19).str.strptime(
        pl.Datetime,'%Y-%m-%dT%H:%M:%S').dt.epoch('s').alias('sec'))
        .group_by(AK+['sec']).agg(
           pl.when(pl.col('Category').n_unique()==1).then(pl.col('Category').first())
             .otherwise(None).alias('Category'),pl.col('DetectorId').first(),
           pl.col('EntityType'),pl.col('EvidenceRole'),
           pl.when((who.n_unique()==1)&valid.all()).then(who.first()).otherwise(None)
           .cast(pl.Int64).alias('user'),pl.col('Category').n_unique().alias('nc'),
           pl.col('DetectorId').n_unique().alias('nd'))
        .sort(['OrgId','sec','AlertId']))
    require(stream.height==held['alerts'] and stream['nd'].max()==1,
            'mixed detector')
    held['with_account'] = stream.height-stream['user'].null_count()
    locations = defaultdict(list)
    for i,((_,batch),key) in enumerate(zip(inputs([None]*group.height,group,meta),
                                           group.select(AK).iter_rows(),strict=True)):
        (col,) = batch
        locations[key].append((i,col[0]))
    del test,group
    gc.collect()
    x = np.empty((2,meta.height,len(NAMES),3),dtype='<f8')
    signs = [None]*meta.height
    audit = Counter(mixed_category=int((stream['nc']>1).sum()))
    for org,orgrows in groupby(stream.select('OrgId','sec','AlertId','Category','DetectorId',
            'EntityType','EvidenceRole','user').iter_rows(),key=lambda z:z[0]):
        for key,sec,user,profile,states,lines,bags,raw in queues(orgrows,models,audit):
            audit['alerts'] += 1
            for i,a in locations.get((org,key),()):
                require(signs[i] is None,'duplicate scoring')
                audit['different_profile'] += int(a!=profile)
                signs[i] = (a.keys()[3],user,sec,states)
                for k,model in enumerate(models):
                    x[k,i] = frequency(model,a,states,lines[k],bags[k])
                    if a==profile:
                        require(tuple(tuple(x[k,i,j]) for j in (1,4,6))==raw[k],'wrong baseline')
    require(audit['alerts']==held['alerts'] and all(signs),'coverage')
    h = sha256()
    for item in signs:
        h.update(json.dumps(item,separators=(',',':')).encode('ascii')+b'\n')
    prior = json.loads(git('show','HEAD:./seal430.json'))
    stats = dict(train=training,fitted=fitted,held=held,fillers=len(dummy),inputs=h.hexdigest())
    require(all(v==prior['inputs'][k] for k,v in stats.items()), 'prior observations')
    signs = [(p,u,t,c[0]) for p,u,t,c in signs]
    identities = sha256(meta.select(KEY).to_numpy().astype('<i8').tobytes()).hexdigest()
    matched = sha256(json.dumps(signs,separators=(',',':')).encode('ascii')).hexdigest()
    require(matched==prior['matched'] and identities==prior['keys'],'prior cohort')
    require(np.isfinite(x).all() and (x>=0).all() and (x<=1).all()
            and np.allclose(x.sum(axis=3),1,atol=1e-12,rtol=0),'probabilities')
    seal = dict(blocks=len(signs),observations=sha256(x.tobytes()).hexdigest(),
                classes=list(LABELS),methods=list(NAMES),keys=identities,matched=matched,
                stats=stats,audit=dict(audit),priors=[list(m.base.prior) for m in models])
    return meta,signs,x,seal


def main(verify):
    if not verify:
        require(not any((HERE/p).exists() for p in (SEAL,SCORED)),'no overwrite')
    files = ['PLAN433.md','capture433.py','score433.py','seal430.json','results430.json',
             'capture420.py','capture400.py','capture393d.py','score393d.py','sealed208.json']
    files += ['../../experiments/article2-attack-state-lab-v02/'+v+'.py' for v in
              ('phase_prior_stream433','phase_case_specificity420','phase_case_specificity_fit420',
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
            save(SCORED,result)
        print('verified' if verify else 'scored',meta.height,flush=True)


if __name__=='__main__':
    require(sys.argv[1:] in (['--collect'],['--verify']),'mode')
    main(sys.argv[1]=='--verify')
