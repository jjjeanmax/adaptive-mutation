"""Audit only. No training or case-level output. Uses the hashed inputs from 441."""
from collections import Counter
import gc
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture393d import GRADE, KEY, LABELS, SOURCE, fetch, git, grades, pl, require, table
from capture400 import inputs
from capture420 import USER, missing_accounts, observations
from phase_case_balance441 import profile
from phase_case_limits455 import ceiling

SEAL, SCORED = 'seal455c.json','results455c.json'
NAMES = ('first','bounded','loss','delay','exact','org','org_user')


def signature(row, batch, h):
    (a,(sec,user,states)), = batch
    base = a.keys()[3]
    require(base and (user is None)==(states[0] is None),'current profile')
    h.update(json.dumps((base,user,sec,states),separators=(',',':')).encode('ascii')+b'\n')
    p,q,r = [profile(a,c) for c in states]
    require(p[:3]==q[:3]==r[:3]==base,'hierarchy')
    return (base,p,q,r,base+(states[0],),base+(row[0],),base+(row[0],user))


def collect(archive):
    prior = json.loads(git('show','HEAD:./seal441.json'))
    train = table(archive,'train',SOURCE+[USER]).filter(pl.col('OrgId')%5!=0)
    dummy = missing_accounts(train)
    train_orgs = set(train['OrgId'])
    del train
    gc.collect()
    test = table(archive,'test',SOURCE+[USER]).filter(pl.col('OrgId')%5==0)
    group,meta,held,history = observations(test,dummy,True)
    require(not train_orgs.intersection(meta['OrgId']) and
            held==json.loads(git('show','HEAD:./seal420.json'))['inputs']['held'],'holdout')
    del test
    gc.collect()
    h,rows = sha256(),[]
    for row,batch in inputs(history,group,meta):
        rows.append(signature(row,batch,h))
    ids = sha256(meta.select(KEY).to_numpy().astype('<i8').tobytes()).hexdigest()
    require(ids==prior['keys'] and h.hexdigest()==prior['inputs'] and
            len(rows)==prior['blocks']==46650 and meta['OrgId'].n_unique()==889,'441 cohort')
    sh = sha256()
    for x,s in zip(rows,meta['shared'],strict=True):
        sh.update(json.dumps((x,s),separators=(',',':')).encode('ascii')+b'\n')
    return meta,rows,dict(blocks=len(rows),keys=ids,inputs=h.hexdigest(),classes=list(LABELS),
                          profiles=list(NAMES),observations=sh.hexdigest())


def scope(rows,y,shared,clean):
    results = {}
    for j,key in enumerate(NAMES):
        groups = {}
        for record,c,s in zip(rows,y,shared,strict=True):
            if clean and s:
                continue
            groups.setdefault(record[j],[0,0,0])[c] += 1
        hist = Counter(tuple(row) for row in groups.values())
        bounds = {}
        for i,k in enumerate(LABELS):
            order = [i]+[s for s in range(3) if i!=s]
            bounds[k] = ceiling(tuple(g[q] for q in order) for g in groups.values())
        results[key] = dict(groups=len(groups),pure=sum(max(g)==sum(g) for g in groups.values()),
                            matched_tp_bp=sum(min(g[:2]) for g in groups.values()),
                            oracle_hits=sum(max(g) for g in groups.values()),
                            counts_of_counts=sorted([*g,n] for g,n in hist.items()),limits=bounds)
    return results


def audit(data):
    from fractions import Fraction as Q
    for part,results in data.items():
        for key,info in results.items():
            hist = info['counts_of_counts']
            totals = [sum(row[j]*row[3] for row in hist) for j in range(3)]
            require(sum(r[3] for r in hist)==info['groups'] and
                    sum(totals)==(46650 if part=='all' else 39651),'groups')
            if part=='all':
                require(totals==[11300,19293,16057],'verdict mix')
            for i,k in enumerate(LABELS):
                out = info['limits'][k]
                a,b = [j for j in range(3) if j!=i]
                u,v = map(Q,out['prices'])
                upper = (u*totals[a]+v*totals[b])/20 + sum(
                    r[3]*max(0,r[i]-u*r[a]-v*r[b]) for r in hist)
                require(min(u,v)>=0 and upper==Q(out['bound']) and
                        int(upper)==out['deterministic_upper'],'dual certificate')
                if key!='first':
                    require(upper>=Q(results['first']['limits'][k]['bound']),'first refinement')
                if key in ('exact','org_user'):
                    parent = 'bounded' if key=='exact' else 'org'
                    require(upper>=Q(results[parent]['limits'][k]['bound']),'refinement')
    require(data['all']['first']['matched_tp_bp']==6881 and
            data['all']['org']['matched_tp_bp']==772,'393 consistency')


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--audit']),'action')
    if sys.argv[1]=='--audit':
        saved = json.loads((HERE/SCORED).read_bytes())
        require(saved['seal']==json.loads(git('show','HEAD:./'+SEAL)),'identity')
        audit(saved['results'])
        print('certificates verified')
        return
    create = sys.argv[1]=='--collect'
    if create:
        require(not (HERE/SCORED).exists() and not (HERE/SEAL).exists(),'no overwrite')
    files = ['PLAN455C.md','capture455c.py','seal441.json','seal420.json','capture420.py',
             'capture400.py','capture393d.py','sealed208.json']
    files += ['../../experiments/article2-attack-state-lab-v02/'+v+'.py' for v in
              ('phase_case_limits455','phase_case_balance441','phase_case_specificity420',
               'phase_case_specificity_fit420','phase_case_profile')]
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
        labeled = meta.join(labels,on=KEY,how='left').sort(KEY)
        require(meta.select(KEY).equals(labeled.select(KEY)),'order')
        y = [LABELS.index(g) for g in labeled['grade']]
        data = {part:scope(rows,y,list(meta['shared']),part!='all') for part in ('all','unshared')}
        audit(data)
        result = dict(seal=seal,results=data)
        if create:
            with (HERE/SCORED).open('x',encoding='utf8',newline='\n') as f:
                json.dump(result,f,sort_keys=True,separators=(',',':'),allow_nan=False)
                f.write('\n')
        require(result==json.loads((HERE/SCORED).read_bytes()),'mismatch')
        print({k:v['limits'][LABELS[0]]['deterministic_upper'] for k,v in data['all'].items()})


if __name__=='__main__':
    main()
