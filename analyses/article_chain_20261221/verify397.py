"""Cross-check 397 deterministically without importing the collector or estimator."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
from pathlib import Path
from random import Random
import json

HERE=Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/(name+'.json')).read_text('utf8'))


def need(v, detail):
    if not v:
        raise ValueError(detail)


def digest(x):
    return sha256(json.dumps(x,separators=(',',':'),sort_keys=True).encode()).hexdigest()


def check():
    data=read('results397')
    seal=read('seal397')
    need(data['seal']==seal and seal['pairs']==1440, 'seal')
    schedule=list(product(range(12),range(1,6),range(2),range(2),range(2),(0,1,8)))
    Random(397131).shuffle(schedule)
    outputs, effects, substitutions = [], [], []
    expected=defaultdict(Counter)
    changes=Counter()
    for i,(seed,op,source,dest,shared,depth) in enumerate(schedule):
        x,y=Random(397000+20*seed+op).sample(range(10000,10000000),2)
        origin = 3 if shared else source+1
        mask=1+(2**op)
        infer=mask if shared else (2**op if source else 1)
        blind=63 if shared else (62 if source else 1)
        numeric=1 if shared or (source==0)==(x<y) else 2**op
        predictions=[(origin,mask,infer,False),(origin,63,blind,False),numeric]
        outputs.append([predictions]*2)
        receipt=(dest,op,[None,25,1,25193,193,193][op])
        effects.append([((j,source),(j,25,193),(j,*receipt)) for j in (2*i,2*i+1)])
        q=op if dest else 0
        models=dict(origin=origin,assumed=infer,opaque=blind,numeric=numeric,
                    forced=2**op,guard=mask,no_source=mask)
        name='same' if shared else 'distinct'
        for part in ('all', str(depth),'q'+str(q), 'crossed' if dest!=source else 'matched',
                     f'{depth}/q{q}',str(depth)+('/crossed' if dest!=source else '/matched')):
            for m,ans in models.items():
                target=(source+1) if m=='origin' else 2**q
                outcome='correct' if ans==target else 'ambiguous' if ans&target else 'excluded'
                expected[(name,part,m)].update(['n',outcome])
    for i,(_,op,source,dest) in enumerate(product(range(12),range(1,6),range(2),range(2))):
        q=op if dest else 0
        old=(source+1, 1+2**op, 2**op if source else 1, False)
        new=(2-source, 1+2**op, 1 if source else 2**op, False)
        receipt=(i,dest,op,[None,25,1,25193,193,193][op])
        substitutions.append(((op,dest,source,[(3,63,63,False)]*6,old,old,new),
                              ((i,1-source),(i,25,193),receipt)))
        changes.update(n=1, withdrawn_or_missing=6, kept_after_late=1, hidden_source_error=1,
                       visible_source_error=0, hidden_phase_error=int(q!=(op if source else 0)),
                       visible_phase_error=int(q!=(0 if source else op)),guard_error=0)
    need(data['faults']==dict(changes),'changes')
    for key,rows in [('forecasts',outputs),('effects',effects),('control',substitutions)]:
        need(digest(rows)==seal[key],key)
    need(data['pairs']==data['twins']==720,'paired')
    b=data['by']
    need(len(b)==2*len(expected)==1008,'row count')
    for (name,part,m), exp in expected.items():
        for stage in ('intake','read'):
            prefix=f'{name}/{stage}/'
            item=b[prefix+part+'/'+m]
            deadline=b[prefix+part+'/origin']
            need(all(item[k]==exp[k] for k in ('n','correct','excluded','ambiguous')), (prefix,part,m))
            need(0<=deadline['delivered']<=deadline['own']<=item['n'],'delivered')
            total=item['n'] if m=='origin' else item['correct']
            need(0<=item['timely']<=item['own']<=total,'timely')
            need(max(0,item['correct']+deadline['delivered']-item['n'])<=item['timely']
                 <=min(item['correct'],deadline['delivered']),'intersection')
            if part=='all':
                for splits in [('0','1','8'),('matched','crossed'),[f'q{i}' for i in range(6)]]:
                    total=Counter()
                    for value in splits:
                        total.update(b[prefix+value+'/'+m])
                    need(total==Counter(item), (prefix,m,splits))
            if part in ('0','1','8'):
                for splits in [['matched','crossed'],[f'q{i}' for i in range(6)]]:
                    total=Counter()
                    for v in splits:
                        total.update(b[prefix+part+'/'+v+'/'+m])
                    need(total==Counter(item), (prefix,m,part,splits))
    need(len(data['timing_ns'])==84,'timing keys')
    for k,row in data['timing_ns'].items():
        need(row['n']==240 and row['median']<=row['p95'],k)
    return len(b)


def releases():
    d=read('results397d')
    e=read('results397e')
    cards=read('cards397e')
    times=e['inputs']['times']
    need(len(times)==len(cards['cards'])==18, 'release denominators')
    for v,t in d['registry'].items():
        need(times[v]==t and cards['cards'][v][1]==d['observations'][v]['posted'],v)
    from datetime import datetime
    def ts(text):
        return datetime.fromisoformat(text.replace(' ','T').removesuffix('Z'))
    for delay in (0,1,30,60,300):
        direct=set()
        feed=set()
        for v,t in times.items():
            published=cards['cards'][v][1]
            if published and (ts(t)-ts(published)).total_seconds()>delay+1:
                direct.add(v)
            for name,created,tag in e['inputs']['events']:
                if tag==v and name=='ReleaseEvent' and (ts(t)-ts(created)).total_seconds()>delay+1:
                    feed.add(v)
        r=cards['review']['summary'][f'all/{delay}']
        need((len(direct),len(feed),len(direct&feed),18-len(direct|feed))==
             (r['direct'],r['feed'],r['both'],r['no_evidence']),'event window')
    return len(times)


if __name__=='__main__':
    print(check(),'group comparisons, three deterministic digests and',releases(),'registration times')
