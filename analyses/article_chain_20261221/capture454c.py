"""First observed BFCL step only. No human verdict is parsed before the seal."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import unicodedata
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture451 import commit, load, require, seal_digest

REV = '2309359d0b0dac8c2d1d5c8e5b50038ef582bafc'
ROOT = 'https://huggingface.co/datasets/YangzeLiu/OpenClawBench/resolve/'+REV+'/data/'
PINS = {
    'human_verified': (70773, '92a4659f7256dd0baa0186132dba17bee332cae46bb834fb6a770bc898dfcabb'),
    'test': (18645196, 'bae887da757e7cec1b43f240259416dc24ef895f4476d64ec5c582cb79d1a674'),
    'train': (174160073, 'b5ed5b78398b02d1df1c3acfdcc4bf978b1e088ef178f8965994a4928ab1e669'),
}
METHODS = ('prior','event','action','question','add','joint','no_question','no_action','no_event','drop25')
STRING = rb'("(?:[^"\\]++|\\.)*+")'
KEY = re.compile(rb'^\{\s*"source_model":\s*'+STRING+rb',\s*"trajectory_id":\s*'+STRING)
SPLIT = re.compile(rb',\s*"split":\s*"(test|train)",\s*"subset":\s*"(gold300|supp140)"')
TASK = re.compile(rb',\s*"task":\s*\{\s*"task_id":\s*'+STRING+rb',\s*"subset":\s*'+STRING+
                  rb',\s*"question":\s*'+STRING+rb'\s*\}')
SILVER = re.compile(rb',\s*"v2_is_anom":\s*(true|false)\s*[,}]')
ACTION = re.compile(rb',\s*"action_text":\s*'+STRING)
EVENT = re.compile(rb',\s*"event_type":\s*'+STRING)
STEPS = re.compile(rb',\s*"steps":\s*\[')
MARK = re.compile(r'(?m)^[ \t]*\[toolCall ([a-z0-9_]+)\]')
WORDS = re.compile(r'[^\W_]+')
LABELS = {'read','execute','tool_call','external_write','reply'}


def source(name):
    size,checksum = PINS[name]
    with urlopen(ROOT+name+'.jsonl',timeout=120) as f:
        content = f.read(size+1)
    require(len(content)==size and sha256(content).hexdigest()==checksum)
    return content


def key(line):
    m = KEY.match(line)
    require(m is not None)
    return tuple(json.loads(field) for field in m.groups())


def human_keys():
    manifest = {}
    for line in source('human_verified').splitlines():
        k = key(line)
        s = SPLIT.match(line,KEY.match(line).end())
        require(s is not None and k not in manifest)
        manifest[k] = tuple(x.decode() for x in s.groups())
    require(Counter(manifest.values())=={('test','gold300'):300,('test','supp140'):116,
                                         ('train','supp140'):24})
    return manifest


def normalize(s):
    return ' '.join(unicodedata.normalize('NFKC',s).casefold().split())


def question(line):
    m = TASK.match(line,KEY.match(line).end())
    require(m is not None)
    task,subset,q = [json.loads(v) for v in m.groups()]
    require(task and isinstance(q,str))
    # Do not assume later turns of a multi-turn question were available.
    first = q.strip().split('\n',1)[0] if 'multi_turn' not in subset else ''
    return task,normalize(q),normalize(first)


def observe(line):
    start = STEPS.search(line)
    require(start is not None)
    first = line[start.end():].lstrip()
    if first.startswith(b']'):
        return ('missing','','')
    require(re.match(rb'\{\s*"step_id":\s*"1"',first))
    a = ACTION.search(first)
    e = EVENT.search(first)
    require(a is not None and e is not None and a.end()<e.start())
    # JSON string contents cannot contain an unescaped closing quote.
    require(re.search(rb',\s*"step_id":',first[:e.start()]) is None)
    raw,event = json.loads(a.group(1)),json.loads(e.group(1))
    require(event in LABELS)
    marks = list(MARK.finditer(raw))
    if len(marks)>1:
        raw = raw[:marks[1].start()]
    return event,raw.strip(),marks[0][1] if marks else ''


def prepare():
    from io import BytesIO
    manifest = human_keys()
    ev,train = {},[]
    seen,tasks,qs,prefixes = set(),set(),set(),set()
    stats = Counter()
    held = []
    for split in ('test','train'):
        for line in BytesIO(source(split)):
            k = key(line)
            require(k not in seen)
            seen.add(k)
            task,q,prefix = question(line)
            stats[split]+=1
            if k in manifest:
                require(split==manifest[k][0])
                ev[k] = (task,q,prefix,*observe(line))
                stats['control_'+split]+=1
            if split=='test' or k in manifest:
                tasks.add(task)
                if q:
                    qs.add(q)
                if prefix:
                    prefixes.add(prefix)
            else:
                y = SILVER.search(line)
                require(y is not None)
                held.append((task,q,prefix,*observe(line),int(y[1]==b'true')))
    require(set(ev)==set(manifest) and stats['test']==2646 and stats['train']==23857)
    for task,q,prefix,event,action,tool,y in held:
        if task in tasks:
            stats['excluded_task']+=1
        elif not q or q in qs:
            stats['excluded_question']+=1
        elif prefix and prefix in prefixes:
            stats['excluded_prefix']+=1
        else:
            train.append(((prefix,event,action),y))
    stats['fitted']=len(train)
    stats['fitted_positive']=sum(y for x,y in train)
    require(0<stats['fitted_positive']<len(train))
    for k in sorted(ev):
        stats['control_missing_question']+=int(not ev[k][2])
        stats['control_missing_action']+=int(not ev[k][4])
    require(len(held)==stats['train']-24)
    return train,ev,manifest,dict(stats)

def features(x):
    q,event,raw=x
    a=normalize(raw)
    t = WORDS.findall(a)[:96]
    s = WORDS.findall(q)[:96]
    out={'e:'+event:1}
    for namespace,words in (('q:',s),('a:',t)):
        for tok in words:
            out[namespace+tok]=1
        for first,second in zip(words,words[1:]):
            out[namespace+first+' '+second]=1
        out[namespace+'#length'+str(len(words).bit_length())]=1
    if t and s:
        common=set(s)&set(t)
        out['i:overlap']=len(common)/len(set(s)|set(t))
        out['i:coverage']=len(common)/len(set(s))
        out['i:copied']=len(common)/len(set(t))
        for word in sorted(common):
            out['i:same:'+word]=1
        for word in s[:5]:
            out['i:op:'+word+' '+event]=1
    return out


def predict(train,ev):
    import numpy as np
    from sklearn.feature_extraction import DictVectorizer
    from sklearn.preprocessing import normalize as unit
    from sklearn.linear_model import LogisticRegression
    from scipy.sparse import hstack
    from threadpoolctl import threadpool_limits

    sizes = Counter()
    for x,y in train:
        sizes.update(features(x).keys())
    vocab={k:i for i,k in enumerate(sorted(k for k in sizes if sizes[k]>=4))}
    def sparse(dataset):
        return ({vocab[k]:v for k,v in features(x).items() if k in vocab} for x in dataset)
    vec=DictVectorizer(sort=True)
    y=np.array([v for x,v in train])
    data=[ev[k][2:5] for k in sorted(ev)]
    other=data+[('',e,a) for q,e,a in data]+[(q,e,'') for q,e,a in data]+[(q,'missing',a) for q,e,a in data]
    fit=vec.fit_transform(sparse(x for x,v in train))
    test=vec.transform(sparse(other))
    selected={}
    for prefix in 'eaqi':
        indices=[vec.vocabulary_[i] for word,i in vocab.items() if word[0]==prefix]
        selected[prefix]=(unit(fit[:,indices]),unit(test[:,indices]))
    n=len(data)
    scores={}
    prior=(1+y.sum())/(2+len(y))
    scores['prior']=[prior]*n
    for name,prefix in [('event','e'),('action','ea'),('question','eq'),('add','eaq'),('joint','eaqi')]:
        u,v=[hstack([selected[j][i] for j in prefix],format='csr') for i in (0,1)]
        with threadpool_limits(limits=1):
            model=LogisticRegression(solver='liblinear',C=1.,max_iter=250,random_state=454)
            model.fit(u,y)
            require(max(model.n_iter_)<250)
            p=model.predict_proba(v)[:,1]
        scores[name]=p[:n]
        if name=='joint':
            for j,label in enumerate(('no_question','no_action','no_event'),1):
                scores[label]=p[n*j:n*(j+1)]
            scores['drop25']=[scores['no_question'][i] if i%4==0 else p[i] for i in range(n)]
    return {k:[round(float(scores[m][i]),10) for m in METHODS] for i,k in enumerate(sorted(ev))}


def fingerprints(ev,manifest,scores):
    return [seal_digest([k,manifest[k],ev[k],scores[k]]) for k in sorted(ev)]


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    flag=sys.argv[1]
    result=HERE/'results454c.json'
    if flag=='--collect':
        require(not result.exists() and not (HERE/'seal454c.json').exists())
    if flag=='--smoke':
        mock=[(('which value','read','value' if i%2 else 'other'),i%2) for i in range(32)]
        demo={i:('t','q',*x,'op') for i,(x,_) in enumerate(mock)}
        require(len(predict(mock,demo))==32)
        print('synthetic classifier smoke test ok')
        return
    train,ev,manifest,stats=prepare()
    scores=predict(train,ev)
    pins=fingerprints(ev,manifest,scores)
    info=dict(pool=stats,methods=list(METHODS),source=REV)
    seal=commit(pins,info,'seal454c.json') if flag=='--collect' else load('seal454c.json')
    require(seal['blocks']==len(pins) and seal['observations']==seal_digest(pins)
            and all(seal[k]==v for k,v in info.items()))
    from score454c import evaluate
    out=dict(seal=seal,**evaluate(ev,manifest,scores,METHODS,source))
    require(pins==fingerprints(ev,manifest,scores))
    if flag=='--collect':
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(out,f,indent=1,sort_keys=True)
            f.write('\n')
    require(load(result.name)==out)
    print(out['gold300']['metrics']['joint'])


if __name__=='__main__':
    main()
