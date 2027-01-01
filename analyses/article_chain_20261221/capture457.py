"""Retrospective GUIDE early forecast. No per-event exports, no intervention."""
from collections import defaultdict
from itertools import groupby
import gc
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture393d import GRADE, KEY, LABELS, SOURCE, fetch, first, git, grades, np, pl, require, table
from capture420 import AK, USER, missing_accounts
from phase_case_frontier457 import HOUR, WINDOWS, Frontier, target
from phase_group_balance441 import Groups
from score457 import audit, measure, known, NAMES, CUT

SEAL, SCORED = 'seal457.json','results457.json'


def extract(df, dummy, role):
    grouped,meta,_,audit = first(df.select(SOURCE))
    events = df.with_columns(pl.col('Timestamp').str.slice(0,19).str.strptime(
        pl.Datetime,'%Y-%m-%dT%H:%M:%S').dt.epoch('s').alias('sec'))
    who = pl.col(USER).filter(pl.col('EntityType')=='User')
    valid = who.is_not_null() & ~who.is_in(dummy)
    rows = (events.group_by(AK+['sec'])
            .agg(pl.col('Category').unique(),pl.col('DetectorId').unique(),
                 who.n_unique().alias('users'),valid.all().alias('complete'),
                 who.first().alias(USER))
            .with_columns(pl.when((pl.col('users')==1) & pl.col('complete'))
                          .then(pl.col(USER)).otherwise(None).cast(pl.Int64).alias('user'))
            .select('OrgId','sec','AlertId','Category','DetectorId','user')
            .sort(['OrgId','sec','AlertId']))
    audit['with_account'] = rows.height-rows['user'].null_count()
    ref = json.loads(git('show','HEAD:./seal420.json'))['inputs'][role]
    require(audit==ref and audit['multi_time']==0 and rows.height==ref['alerts'],'alert audit')
    # Only for scoring and supervised training. Never passed to forecast().
    first_rows = (grouped.select(KEY+['AlertId']).join(rows.select(AK+['user','sec']),on=AK)
                  .group_by(KEY).agg(pl.col('user').first(),pl.col('sec').first()))
    meta = meta.join(first_rows,on=KEY).sort(KEY)
    require(meta.height==ref['incidents'],'case alignment')
    return rows,meta


def endpoints(rows):
    return dict(rows.group_by('OrgId').agg(pl.col('sec').max()).iter_rows())


def forecast(rows, mode):
    # No case data here. Only the traffic observed to this point in the stream.
    for org,tenant in groupby(rows.iter_rows(),key=lambda z:z[0]):
        state = Frontier()
        for i,(stamp,batch) in enumerate(groupby(tenant,key=lambda z:z[1]),1):
            if mode=='loss' and i%5==0:
                continue
            t = stamp + (60 if mode=='delay' else 0)
            incoming = []
            for _,_,_,cats,dets,user in batch:
                if user is not None and len(cats)==len(dets)==1 and cats[0] and dets[0]:
                    incoming.append((user,cats[0],dets[0]))
            for user,features in state.publish(t,incoming).items():
                yield (org,user,t),features


def targets(meta, labels):
    frame = meta.join(labels,on=KEY,how='left').sort(KEY)
    require(frame.select(KEY).equals(meta.select(KEY)),'truth pairing')
    return list(frame.filter(pl.col('first_alerts')==1)
                .select('OrgId','user','sec','grade','shared').iter_rows())


def collect(archive):
    train = table(archive,'train',SOURCE+[USER,GRADE]).filter(pl.col('OrgId')%5!=0)
    dummy = missing_accounts(train)
    rows,meta = extract(train,dummy,'train')
    labels = grades(train)
    del train
    gc.collect()
    ends = endpoints(rows)
    tp,unknown = known(targets(meta,labels))
    groups = Groups(2)
    used = hits = edge = censored = 0
    for (org,user,t),features in forecast(rows,'full'):
        if t+HOUR>ends[org]:
            edge += 1
            continue
        y = target(t,tp.get((org,user),()))
        if not y and target(t,unknown.get((org,user),())):
            censored += 1
            continue
        groups.add(org,features,y)
        used += 1
        hits += y
    model = groups.freeze(4.0,20.0)
    del groups,rows,labels,tp,unknown,meta
    gc.collect()
    test = table(archive,'test',SOURCE+[USER]).filter(pl.col('OrgId')%5==0)
    rows,meta = extract(test,dummy,'held')
    del test
    gc.collect()
    ids = sha256(meta.select(KEY).to_numpy().astype('<i8').tobytes()).hexdigest()
    prior = json.loads(git('show','HEAD:./seal441.json'))
    require(ids==prior['keys'] and meta['first_alerts'].max()==1 and
            meta['user'].null_count()==46650-36323 and
            not set(ends).intersection(meta['OrgId']),'441 held')
    outputs,summary = {},{}
    digest = sha256()
    for mode in ('full','loss','delay'):
        points,pred = [],[]
        for point,f in forecast(rows,mode):
            points.append(point)
            pred.append([model.predict(f[:j])[1] for j in (0,1,3,4)])
            digest.update(json.dumps((mode,point,f),separators=(',',':')).encode('ascii')+b'\n')
        p = np.array(pred,dtype='<f8')
        require(p.shape==(len(points),len(NAMES)) and np.isfinite(p).all()
                and (p>=0).all() and (p<=1).all(),'probability')
        digest.update(p.tobytes())
        outputs[mode] = (points,p)
        summary[mode] = len(points)
    payload = dict(blocks=len(meta),keys=ids,methods=list(NAMES),counts=summary,
                   training=dict(used=used,hits=hits,edge=edge,ungraded=censored),cuts=list(CUT),
                   windows=list(WINDOWS),observations=digest.hexdigest())
    return meta,(outputs,endpoints(rows)),payload


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--audit']),'action')
    if sys.argv[1]=='--audit':
        saved = json.loads((HERE/SCORED).read_bytes())
        require(saved['seal']==json.loads(git('show','HEAD:./'+SEAL)),'identity')
        audit(saved['results'])
        print('aggregate checks passed')
        return
    create = sys.argv[1]=='--collect'
    if create:
        require(not (HERE/SCORED).exists() and not (HERE/SEAL).exists(),'no overwrite')
    files = ['PLAN457.md','capture457.py','score457.py','seal441.json','seal420.json',
             'capture420.py','capture393d.py','score393d.py','sealed208.json']
    files += ['../../experiments/article2-attack-state-lab-v02/'+v+'.py' for v in
              ('phase_case_frontier457','phase_group_balance441','phase_case_profile')]
    for name in files:
        f = HERE/name
        path = f.resolve().relative_to(HERE.parents[1]).as_posix()
        require(f.read_bytes().replace(b'\r\n',b'\n') == git('show','HEAD:'+path),name)
    program = git('rev-parse','HEAD').decode().strip()
    with fetch() as archive:
        meta,rows,payload = collect(archive)
        if create:
            print(json.dumps(dict(program=program,**payload),separators=(',',':')),flush=True)
            for _ in range(1800):
                if (HERE/SEAL).exists() and git('ls-files',SEAL).strip():
                    p = subprocess.run(['git','show','HEAD:./'+SEAL],cwd=HERE,capture_output=True)
                    if p.returncode==0 and json.loads(p.stdout)==dict(program=program,**payload):
                        break
                time.sleep(1)
            else:
                raise TimeoutError('no matching seal')
        seal = json.loads(git('show','HEAD:./'+SEAL))
        require(all(seal[k]==v for k,v in payload.items()),'seal mismatch')
        labels = grades(table(archive,'test',KEY+[GRADE]).filter(pl.col('OrgId')%5==0))
        cases = targets(meta,labels)
        outputs,ends = rows
        require(len(cases)==46650,'test cases')
        data = {mode:measure(points,p,ends,cases) for mode,(points,p) in outputs.items()}
        audit(data)
        result = dict(seal=seal,results=data)
        if create:
            with (HERE/SCORED).open('x',encoding='utf8',newline='\n') as f:
                json.dump(result,f,sort_keys=True,separators=(',',':'),allow_nan=False)
                f.write('\n')
        require(result==json.loads((HERE/SCORED).read_bytes()),'mismatch')
        print({k:v['coverage'][0][0] for k,v in data.items()})


if __name__=='__main__':
    main()
