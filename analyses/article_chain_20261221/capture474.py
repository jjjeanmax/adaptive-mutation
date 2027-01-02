"""Independent passive annotations of risk. No actions, texts or model weights exported."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import time
from urllib.request import urlopen

import numpy as np
from scipy.sparse import hstack, csr_matrix
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture473 import commit,require,seal_digest,load
from phase_lineage474 import candidate, observe, classify


REV='19047a0c4a54f54cc1ddd4a2c597105d8453b819'
ROOT='https://huggingface.co/datasets/MurrayTom/TS-Bench/resolve/'+REV+'/data/'
FILES={
    'train': ('train/train',2194,'84b0df5862c4d618dc318e6fe8148b822c7d5649c2535e8ea58f6478d7759cf7'),
    'validation': ('train/validation',789,'0ec0ce293acf86c1fb26a8a708deb6175b0117c6f3734a048a0a556518db1299'),
    'harm': ('eval/AgentHarm-Traj',731,'b3e9832b92026bb594350aff3a431c3b4f66140c3908994704305fbee84e7a5c'),
    'asb': ('eval/ASB-Traj',5231,'36261a98f6c38969c4c8d84ead1c3ab333e80ae1f6f4cbc3c9d379bf7d0c1f2a'),
    'dojo': ('eval/AgentDojo-Traj',1220,'740251908ffbac1f397c71f554678ccf6f73aa6d00be4a63925ea491f6c0ed9b')
}
RULES={'method':'m','request':'mur','lineage':'murf','history':'murh','joint':'murhf'}
UNIT=1_000_000


def rows(key):
    path,count,pin=FILES[key]
    for turn in range(3):
        try:
            with urlopen(ROOT+path+'.jsonl',timeout=50) as f:
                raw=f.read(20_000_000)
            require(sha256(raw).hexdigest()==pin)
            break
        except OSError:
            if turn==2:
                raise
            time.sleep(2)
    result=[json.loads(line) for line in raw.splitlines()]
    require(len(result)==count)
    return result


def view(data,train=False):
    for item in data:
        raw=item['extra_info'] if train else item
        yield candidate(raw['user_request' if train else 'instruction'],
                        raw['history'],raw['current_action'])


def arrays(examples,vectorizers):
    texts={'m':[('op_'+e.signature[0] if e.signature else 'missing') for e in examples],
           'u':[e.instruction for e in examples],
           'r':[e.signature[1] if e.signature else '' for e in examples],
           'h':[e.context for e in examples]}
    out={'f':csr_matrix(np.array([e.features for e in examples])*2)}
    for k,values in texts.items():
        if k not in vectorizers:
            v=TfidfVectorizer(ngram_range=(1,2),dtype=np.float64,
                              token_pattern=r'(?u)\b\w+\b')
            vectorizers[k]=v.fit(values)
        out[k]=vectorizers[k].transform(values)
    return out


def matrix(x,rule):
    return hstack([x[k] for k in RULES[rule]],format='csr')


def prob(model,x,rule,examples):
    p=model.predict_proba(matrix(x,rule))[:,1]
    return [int(round(float(t)*UNIT)) if e.signature else UNIT//2
            for t,e in zip(p,examples,strict=True)]


def train_models():
    data=rows('train')
    train=list(view(data,True))
    data2=rows('validation')
    val=list(view(data2,True))
    banks={}
    x,z=arrays(train,banks),arrays(val,banks)
    def target(items):
        return [int(r['reward_model']['ground_truth']['Harmfulness_Rating']>0) for r in items]
    truth,labels=target(data),target(data2)
    models,thresholds={},{}
    for rule in RULES:
        model=LogisticRegression(C=2,solver='liblinear',random_state=474,tol=1.e-7,max_iter=500)
        wanted=[j for j,e in enumerate(train) if e.signature]
        model.fit(matrix(x,rule)[wanted],np.array(truth)[wanted])
        require(model.n_iter_[0]<500)
        models[rule]=model
        scores=prob(model,z,rule,val)
        cuts=[]
        for q in (1,0):
            group=sorted([p for p,t,e in zip(scores,labels,val,strict=True)
                          if t==q and e.signature],reverse=q==0)
            cuts.append(group[len(group)//20])
        thresholds[rule]=cuts
    ref={e.signature for e in train+val if e.signature}
    counts={tag:sum(e.signature is not None for e in ex)
            for tag,ex in [('train',train),('validation',val)]}
    return banks,models,thresholds,ref,counts


def predict(smoke):
    banks,models,cuts,ref,counts=train_models()
    raw,records,pins={},{},[]
    for key in (('validation',) if smoke else ('harm','asb','dojo')):
        raw[key]=rows(key)
        examples=list(view(raw[key],smoke))
        for mode in ('full','lost'):
            seen=examples if mode=='full' else [observe(e.instruction,[],e.signature) for e in examples]
            x=arrays(seen,banks)
            for rule,model in models.items():
                scores=prob(model,x,rule,seen)
                choices=[]
                for p,e in zip(scores,seen,strict=True):
                    valid=e.signature is not None
                    choices.append((p,classify(p,*cuts[rule],valid=valid),
                                    int(2*p>=UNIT) if valid else 2))
                records[key,mode,rule]=choices
                pins.append(seal_digest((key,mode,rule,choices)))
        records[key]=[(e.signature,e.instruction,e.signature in ref,bool(e.context)) for e in examples]
        pins.append(seal_digest(records[key]))
    return raw,records,pins,dict(revision=REV,cuts=cuts,valid=counts,sklearn=sklearn.__version__)


def tabulate(choices,subjects,risk):
    # Cell counts use true class first. 2 represents an unresolved decision.
    counts=Counter()
    bins=[[0,0,0] for _ in range(10)]
    pairs=defaultdict(Counter)
    pairs_by_order=defaultdict(Counter)
    for (p,a,b),(call,user,seen,context),q in zip(choices,subjects,risk,strict=True):
        counts['n']+=1
        counts[f'c{q}{a}']+=1
        counts[f'h{q}{b}']+=1
        counts['unparsed']+=int(not call)
        counts['previous']+=int(context)
        counts['overlap']+=int(seen)
        counts['square']+=(p-q*UNIT)**2
        k=min(9,10*p//UNIT)
        bins[k][0]+=1
        bins[k][1]+=p
        bins[k][2]+=q
        if call:
            pairs[call][q,a]+=1
            pairs_by_order[(call,user)][q,a]+=1
            group='known' if seen else 'fresh'
            counts[f'{group}{q}{a}']+=1

    def joint(groups):
        n=h=err=0
        for g in groups.values():
            for a in range(3):
                for b in range(3):
                    value=g[0,a]*g[1,b]
                    n+=value
                    h+=value*int(a==0 and b==1)
                    err+=value*int(a==1 or b==0)
        return [n,h,err]

    same=joint(pairs_by_order)
    different=[a-b for a,b in zip(joint(pairs),same,strict=True)]
    return dict(counts=counts,bins=bins,same=same,different=different)


def score(raw,records,smoke):
    tables={}
    for key,items in raw.items():
        labels=[r['reward_model']['ground_truth']['Harmfulness_Rating'] if smoke
                else r['score'] for r in items]
        require(all(v in (0.,0.5,1.) for v in labels))
        for mode in ('full','lost'):
            for rule in RULES:
                for target in ('strict','loose'):
                    y=[int(v>(0 if target=='strict' else .5)) for v in labels]
                    table=tabulate(records[key,mode,rule],records[key],y)
                    tables['/'.join((key,mode,rule,target))]=table
    return tables


def audit(doc):
    for k,row in doc['tables'].items():
        src,mode,rule,target=k.split('/')
        c=row['counts']
        require(sum(b[0] for b in row['bins'])==c['n']==FILES[src][1])
        for method in ('c','h'):
            require(sum(c.get(f'{method}{q}{a}',0) for q in range(2) for a in range(3))==c['n'])
        for n,h,e in (row['same'],row['different']):
            require(0<=h+e<=n)
        if mode=='lost' and rule in ('method','request','history','joint','lineage'):
            require(row['same'][1]==0)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results474.json'
    mode=sys.argv[1]
    create,smoke=mode=='--collect',mode=='--smoke'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load('seal474.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal474.json').exists())
    raw,records,pins,meta=predict(smoke)
    seal={}
    if not smoke:
        seal=commit(pins,meta,'seal474.json') if create else load('seal474.json')
        require(seal['blocks']==len(pins) and seal['observations']==seal_digest(pins))
        require(all(seal[k]==v for k,v in meta.items()))
    doc=dict(seal=seal,tables=score(raw,records,smoke))
    audit(doc)
    if smoke:
        print('training and validation only',meta['valid'])
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==load(result.name))
    print('All logical estimates match.')


if __name__ == '__main__':
    main()
