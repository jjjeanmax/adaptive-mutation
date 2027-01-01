"""Paired passive loss of operation starts and return codes on pinned extracts."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture462b import archive,c,commit,load,seal_digest,require,inspect,paired
from capture459 import observe
from phase_channels462c import ARMS,MODES,channel,predict,train,ABSENT,CODE,possible

PAIRS = ((0,1),(1,2))
FIELDS = ('n','h','e','w','first','excluded')
MISSING = ('hidden','hidden_first','no_code')


def origin(fam):
    # Shared for both variants and both lanes. No class, response, family
    # position or group-specific parameter is available to the estimator.
    return int(sha256(json.dumps(['462c',*fam]).encode()).hexdigest(),16)%20


def lane_check(training):
    by_line = {}
    for src,row,lines in paired(training):
        candidates = possible(observe(row))
        for i,(actor,line) in enumerate(zip(c.ref.ACTORS,lines,strict=True)):
            keys = [candidates[x[7]] for x in line]
            require(all(i in k for k in keys))
            by_line[src,row['split'],row['run_id'],actor] = [len(k)==1 for k in keys]
    return by_line


def record(model,key,fam,line,unique):
    start = origin(fam)
    saved = {m:list(predict(model,line,m,start)) for m in MODES}
    require(len(line)==len(unique))
    pin = seal_digest((key,fam,start,line,unique,saved))
    return (key,fam,zlib.compress(json.dumps((unique,saved),separators=(',',':')).encode(),1)),pin


def capture(smoke):
    for p in [*(c.a.BASE/p for p in c.a.PINS), *(c.ROOT/v[0] for v in c.PINS.values())]:
        require(p.drive.upper() in ('C:','F:') and c.safe(p).is_file())
    known,groups,ta,members,seen = inspect(True,{})
    lines = []
    preview = []
    for key,line in archive(True,True):
        require(known.pop(key)==seal_digest([(o,s,None) for o,s,_ in line]))
        lines.append(line)
        if line and len(preview)<3:
            preview.append((key,line))
    require(not known and len(lines)==144 and sum(map(len,lines))==ta['start']==37936)
    model = train(lines)
    pins,records = [],[]
    if smoke:
        unique = lane_check(True)
        for key,line in preview:
            block,pin = record(model,key,members[key],[(o,s,None) for o,s,_ in line],unique[key])
            records.append(block)
            pins.append(pin)
        doc = score(records,pins,training_sample=preview)
        audit(doc,smoke=True)
        require(json.loads(json.dumps(doc))==doc)
        print('training only',ta)
        return
    test,_,ca,membership,_ = inspect(False,groups,seen)
    unique = lane_check(False)
    require(not set(members).intersection(membership) and ca['groups']==162)
    for key,line in archive(False,False):
        require(test.pop(key)==seal_digest(line))
        block,pin = record(model,key,membership[key],line,unique.pop(key))
        records.append(block)
        pins.append(pin)
    require(not test and not unique and len(records)==648)
    return records,pins,dict(train=dict(ta),control=dict(ca),models=list(ARMS),modes=list(MODES))


def total(table):
    totals = defaultdict(Counter)
    for name,row in table.items():
        src,_,rest = name.split('/',2)
        totals[src+'/'+rest].update(row)
        totals['all/'+rest].update(row)
    return totals


def score(records,pins,*,training_sample=None):
    observed,probe = defaultdict(Counter),defaultdict(Counter)
    lanes = defaultdict(Counter)
    changes,families = defaultdict(Counter),defaultdict(Counter)
    source = archive(False,True) if training_sample is None else training_sample
    for (saved,fam,raw),pin,(key,line) in zip(records,pins,source,strict=True):
        unique,out = json.loads(zlib.decompress(raw))
        start = origin(fam)
        require(saved==key and pin==seal_digest((key,fam,start,[(o,s,None) for o,s,q in line],unique,out)))
        src,split,_,_ = key
        for mode,rows in out.items():
            cells = [[observed[f'{src}/{split}/{mode}/{a}/q{q}'] for q in range(6)] for a in ARMS]
            offline = [[probe[f'{src}/{split}/{mode}/{a}/q{q}'] for q in range(6)] for a in ARMS]
            flips = [[changes[f'{mode}/{ARMS[i]}_{ARMS[j]}/q{q}'] for q in range(6)] for i,j in PAIRS]
            group = [families[*fam,mode,ARMS[i]+'_'+ARMS[j]] for i,j in PAIRS]
            prev = None
            for index,((_,_,q),vals) in enumerate(zip(line,rows,strict=True)):
                bit = 1<<q
                first = q!=prev
                prev = q
                if mode=='full':
                    linked = unique[index]
                    z = lanes[f'q{q}']
                    z.update(n=1,unique=int(linked),w=int(first),first_unique=int(linked and first),
                             h=int(linked and vals[2]==bit),first=int(linked and first and vals[2]==bit))
                loss = channel(mode,index,start)
                hidden = loss==ABSENT
                for i,m in enumerate(vals):
                    a,b = cells[i][q],offline[i][q]
                    hit = int(m==bit)
                    bad = int(not m&bit)
                    a['n'] += 1
                    a['hidden'] += hidden
                    a['no_code'] += loss==CODE
                    a['h'] += hit and not hidden
                    a['e'] += bad and not hidden
                    b['n'] += 1
                    b['h'] += hit
                    b['e'] += bad
                    if first:
                        a['w'] += 1
                        a['hidden_first'] += hidden
                        a['first'] += hit and not hidden
                        a['excluded'] += bad and not hidden
                        b['w'] += 1
                        b['first'] += hit
                        b['excluded'] += bad
                if hidden:
                    continue
                for k,(i,j) in enumerate(PAIRS):
                    old,new = vals[i],vals[j]
                    if old==new:
                        continue
                    u = flips[k][q]
                    u['diff'] += 1
                    u['gain'] += new==bit
                    u['loss'] += old==bit
                    u['fixed'] += not old&bit and bool(new&bit)
                    u['new'] += not new&bit and bool(old&bit)
                    group[k]['h'] += (new==bit)-(old==bit)
                    group[k]['e'] += bool(old&bit)-bool(new&bit)
                    if first:
                        u['first_gain'] += new==bit
                        u['first_loss'] += old==bit
                        group[k]['first'] += (new==bit)-(old==bit)
    by_group = defaultdict(Counter)
    for (src,_,mode,pair),diff in families.items():
        for k in ('h','e','first'):
            by_group[f'{src}/{mode}/{pair}/{k}'][str((diff[k]>0)-(diff[k]<0))] += 1
    for table,keys in ((observed,FIELDS+MISSING),(probe,FIELDS)):
        for v in table.values():
            for field in keys:
                v[field] += 0
    return dict(archive=total(observed),probe=total(probe),split=observed,lanes=lanes,
                changes=changes,groups=by_group)


def audit(doc,smoke=False):
    base = {} if smoke else load('results462b.json')['archive']
    probe,obs = doc['probe'],doc['archive']
    for phase,v in doc['lanes'].items():
        ref = obs['all/full/retain/'+phase]
        require(v['n']==ref['n'] and v['w']==ref['w'])
        require(v['h']<=v['unique']<=v['n'] and v['first']<=v['first_unique']<=v['w'])
    for mode in MODES:
        for a in ARMS:
            n = 0
            for q in range(6):
                tag = f'all/{mode}/{a}/q{q}'
                old = obs[f'all/{mode}/slot/q{q}']
                v,p = obs[tag],probe[tag]
                require(v['n']==p['n']==old['n'] and v['w']==p['w']==old['w'])
                require(all(v[k]==old[k] for k in MISSING))
                require(v['h']+v['e']+v['hidden']<=v['n'])
                require(v['first']+v['excluded']+v['hidden_first']<=v['w'])
                require(all(0<=p[k]-v[k]<=v['hidden'] for k in ('h','e')))
                require(all(0<=p[k]-v[k]<=v['hidden_first'] for k in ('first','excluded')))
                if mode in ('full','loss','block_code'):
                    require(v['hidden']==0)
                if mode in ('full','delete','block_delete'):
                    require(v['no_code']==0)
                if mode=='block_delete':
                    require(v['hidden']==obs[f'all/block_code/{a}/q{q}']['no_code'])
                    m = obs[f'all/mixed/{a}/q{q}']
                    require(v['hidden']==m['hidden']+m['no_code'])
                n += v['n']
                if not smoke:
                    for src in ('all','r04','r05','r06'):
                        key = f'{src}/{mode}/{a}/q{q}'
                        if mode in ('full','loss') and a in ('retain','slot'):
                            require(probe[key]==base[key])
                        if mode=='delete' and a=='retain':
                            require(probe[key]==base[f'{src}/loss/prep/q{q}'])
            require(smoke or n==231656)
        for i,j in PAIRS:
            name = ARMS[i]+'_'+ARMS[j]
            for q in range(6):
                d = Counter(doc['changes'][f'{mode}/{name}/q{q}'])
                a,b = (obs[f'all/{mode}/{ARMS[k]}/q{q}'] for k in (i,j))
                require(d['gain']-d['loss']==b['h']-a['h'])
                require(d['first_gain']-d['first_loss']==b['first']-a['first'])
                require(d['new']-d['fixed']==b['e']-a['e'])
            for k in ('h','e','first'):
                require(smoke or sum(sum(doc['groups'][f'{src}/{mode}/{name}/{k}'].values())
                                     for src in ('r04','r05','r06'))==162)


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke'],['--audit']))
    mode = sys.argv[1]
    result = HERE/'results462c.json'
    if mode=='--smoke':
        capture(True)
        return
    if mode=='--audit':
        doc = load(result.name)
        require(doc['seal']==load('seal462c.json'))
        audit(doc)
        print('saved counters checked')
        return
    if mode=='--collect':
        require(not result.exists() and not (HERE/'seal462c.json').exists())
    records,pins,meta = capture(False)
    seal = commit(pins,meta,'seal462c.json') if mode=='--collect' else load('seal462c.json')
    require(seal['blocks']==len(records)==648 and seal['observations']==seal_digest(pins)
            and all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,**score(records,pins))
    audit(doc)
    if mode=='--collect':
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print(doc['archive']['all/block_code/retain/q2'])


if __name__=='__main__':
    main()
