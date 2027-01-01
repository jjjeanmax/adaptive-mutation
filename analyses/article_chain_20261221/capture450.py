"""One retrospective external replay on GUIDE v2. No event or model export.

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
from capture400 import COLUMNS, FIELDS, placeholders
from capture420 import AK, USER
from phase_case_specificity420 import Specificity
from phase_case_repeat450 import Repetition, extend
from phase_case_balance441 import profile
from phase_group_balance441 import Groups
from score450 import evaluate, NAMES

SEAL, SCORED = 'seal450.json', 'results450.json'


def histories(df, dummy, stress):
    grouped,meta,_,audit = first(df.select(SOURCE))
    require(audit['multi_time']==audit['missing_key_or_stamp']==0,'clock')
    events = df.with_columns(pl.col('Timestamp').str.slice(0,19).str.strptime(
        pl.Datetime,'%Y-%m-%dT%H:%M:%S').dt.epoch('s').alias('sec'))
    person = pl.col('EntityType')=='User'
    who = pl.col(USER).filter(person)
    valid = who.is_not_null() & ~who.is_in(dummy[0])
    extra = []
    for j,(kind,field) in enumerate(COLUMNS.items()):
        if not j:
            require(field==USER,'field order')
            continue
        take = ((pl.col('EntityType')==kind) & pl.col(field).is_not_null()
                & ~pl.col(field).is_in(dummy[j]))
        extra.append(pl.col(field).filter(take).cast(pl.Int64).unique().alias(field))
    rows = (events.group_by(AK+['sec']).agg(pl.col('DetectorId').unique(),*extra,
            pl.when((who.n_unique()==1)&valid.all()).then(who.first()).otherwise(None)
              .cast(pl.Int64).alias('user'))
            .select('OrgId','sec','AlertId','DetectorId','user',*FIELDS[1:])
            .sort(['OrgId','sec','AlertId']))
    require(rows.height==audit['alerts'],'unique messages')
    audit['with_account'] = rows.height-rows['user'].null_count()
    locations = defaultdict(list)
    for i,k in enumerate(grouped.select(AK).iter_rows()):
        locations[k].append(i)
    slots = [None]*grouped.height
    for org, orgrows in groupby(rows.iter_rows(),key=lambda z:z[0]):
        modes = ({},{'omit_period':5},{'lag':86400}) if stress else ({},)
        counts = [Specificity(**kw) for kw in modes]
        peers = [Repetition(**kw) for kw in modes]
        for sec,items in groupby(orgrows,key=lambda z:z[1]):
            batch = list(items)
            require(all(len(r[3])==1 for r in batch),'detector')
            pairs = tuple((r[3][0],r[4]) for r in batch)
            nodes = tuple((r[3][0],r[4],frozenset((kind,v) for kind,values in enumerate(r[5:]) for v in values))
                          for r in batch)
            base = [h.before(sec,pairs) for h in counts]
            detail = [h.before(sec,nodes) for h in peers]
            for j,r in enumerate(batch):
                for i in locations.get((org,r[2]),()):
                    require(slots[i] is None,'reused row')
                    slots[i] = sec,r[4],tuple(x[j] for x in base),tuple(x[j] for x in detail),tuple(sorted(nodes[j][2]))
    require(all(slots),'coverage')
    return grouped,meta,audit,slots


def collect(archive):
    train = table(archive,'train',SOURCE+FIELDS+[GRADE]).filter(pl.col('OrgId')%5!=0)
    dummy = placeholders(train)
    group,meta,training,history = histories(train,dummy,False)
    meta = meta.join(grades(train),on=KEY).sort(KEY)
    train_orgs = set(meta['OrgId'])
    del train
    gc.collect()
    models,fitted = [],[]
    for clean in (False,True):
        counts = Groups(3)
        n = 0
        for row,batch in inputs(history,group,meta):
            if not row[4] or clean and row[3]:
                continue
            n += 1
            for alert,obs in batch:
                key = extend(profile(alert,obs[2][0]),obs[3][0])
                counts.add(row[0],key,LABELS.index(row[4]),1/len(batch))
        models.append(counts.freeze(4.0,20.0))
        fitted.append(n)
        del counts
    del history,group,meta
    gc.collect()
    prior = json.loads(git('show','HEAD:./seal420.json'))
    require(fitted==prior['inputs']['fitted'] and training==prior['inputs']['train'],'training')
    test = table(archive,'test',SOURCE+FIELDS).filter(pl.col('OrgId')%5==0)
    group,meta,held,history = histories(test,dummy,True)
    require(not train_orgs.intersection(meta['OrgId']) and held==prior['inputs']['held'],'holdout')
    del test
    gc.collect()
    x = np.empty((2,meta.height,len(NAMES),3),dtype='<f8')
    signs,context,objects = [],[],[]
    h = sha256()
    for i,(_,batch) in enumerate(inputs(history,group,meta)):
        (a,(sec,user,states,views,ids)), = batch
        objects.append(ids)
        require(a.keys()[3] and (user is None)==(states[0] is None),'current profile')
        signs.append((a.keys()[3],user,sec,states[0]))
        context.append(views)
        h.update(json.dumps((a.keys()[3],user,sec,states),separators=(',',':')).encode('ascii')+b'\n')
        for k,m in enumerate(models):
            p,loss,delay = [profile(a,c) for c in states]
            q,ql,qd = [extend(raw,extra) for raw,extra in zip((p,loss,delay),views,strict=True)]
            x[k,i] = [m.predict(z) for z in (p[:3],p,q[:6],q,loss,ql,delay,qd)]
    require(np.isfinite(x).all() and (x>=0).all() and (x<=1).all()
            and np.allclose(x.sum(axis=3),1,atol=1e-12,rtol=0),'probabilities')
    identities = sha256(meta.select(KEY).to_numpy().astype('<i8').tobytes()).hexdigest()
    matched = sha256(json.dumps(signs,separators=(',',':')).encode('ascii')).hexdigest()
    require(matched==prior['matched'] and identities==prior['keys'] and
            h.hexdigest()==prior['inputs']['inputs'],'reference cases')
    codes = sha256(json.dumps(objects,separators=(',',':')).encode('ascii')).hexdigest()
    require(codes==json.loads(git('show','HEAD:./seal435.json'))['matching_objects'],'objects')
    hctx = sha256(json.dumps(context,separators=(',',':')).encode('ascii')).hexdigest()
    extra = [sum(bool(v[j]) for v in context) for j in range(3)]
    repeat = [sum(bool(v[j]) and v[j][-1]>0 for v in context) for j in range(3)]
    payload = dict(blocks=len(signs),observations=sha256(x.tobytes()).hexdigest(),
                   classes=list(LABELS),methods=list(NAMES),keys=identities,matched=matched,
                   fitted=fitted,inputs=h.hexdigest(),context=hctx,objects=codes,
                   applicable=extra,repeated=repeat,numpy=np.__version__,polars=pl.__version__)
    return meta,signs,x,payload


def main(verify):
    if not verify:
        require(not any((HERE/p).exists() for p in (SEAL,SCORED)),'no overwrite')
    files = ['PLAN450.md','capture450.py','score450.py','seal420.json','results441.json','seal435.json',
             'capture420.py','capture400.py','capture393d.py','score393d.py','sealed208.json']
    files += ['../../experiments/article2-attack-state-lab-v02/'+v+'.py' for v in
              ('phase_group_balance441','phase_case_balance441','phase_case_specificity420','phase_case_specificity_fit420',
               'phase_case_profile','phase_case_repeat450')]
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
