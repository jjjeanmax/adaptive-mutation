"""Compare CAD and corrected ABL with our sealed answers. Never import peer code."""
from base64 import b64decode
from collections import Counter
from hashlib import sha256
from pathlib import Path
import ast
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
OUT=HERE/'check343.json'


def check(ok):
    if not ok:
        raise ValueError('inconsistent archive')


def load(path,pin=None):
    raw=path.read_bytes()
    check(pin is None or sha256(raw).hexdigest()==pin)
    return json.loads(raw)


def passed(v):
    return all(5*a>=4*(a+b+c) and 20*b<=a+b+c for a,b,c in v)


def files(root,pattern):
    found=sorted(root.glob(pattern))
    check(found)
    records={}
    for f in found:
        d=load(f)
        if 'out' in d:
            for rule,sets in d['out'].items():
                for split,rows in sets.items():
                    for name,v in rows.items():
                        key=(rule,split+'|'+name)
                        check(key not in records)
                        records[key]=v
        else:
            for rule,rows in d.items():
                for name,v in rows.items():
                    key=(rule,name)
                    check(key not in records)
                    records[key]=v
    return records


def compare(peer,local):
    seal=load(HERE/'seal334c.json')
    src=(HERE/'capture334c.py').read_bytes()
    check(sha256(src).hexdigest()==seal['code']['capture334c.py'])
    mapping=next(ast.literal_eval(stmt.value) for stmt in ast.parse(src).body
                 if isinstance(stmt,ast.Assign) and getattr(stmt.targets[0],'id',None)=='ZIPS')
    forecast=load(local/'series334/forecasts334c.json',seal['forecasts'])
    report={}
    for file,pin in mapping.items():
        name=Path(file).stem
        raw=(peer/'lab02'/file).read_bytes()
        check(sha256(raw).hexdigest()==pin)
        data=json.loads(zlib.decompress(raw))
        prior=files(peer/'m94/CAD','cad_'+name+'_*.json')
        comb=files(peer/'m94/CAD','comb_'+name+'_*.json')
        abl=files(peer/'m94/ABL','abl_'+name+'_*.json')
        c=Counter()
        for idx,r in enumerate(data):
            key=r['split']+'|'+r['id']
            y=[v[6] for v in r['rows']]
            c.update(observations=len(y),records=1)
            answers={}
            for clock,title in [('physical','настоящее время'),('adaptive','часы Codex')]:
                for variant,text in [('all','полное ядро'),('relative','без двух порогов'),
                                     ('none','без трёх правил длительности')]:
                    rule=clock+'/'+variant
                    n,h,encoded=forecast[name][str(idx)][rule]
                    masks=zlib.decompress(b64decode(encoded,validate=True))
                    check(len(y)==len(masks)==n and sha256(masks).hexdigest()==h)
                    vectors=[[0,0,0] for i in range(6)]
                    for actual,m in zip(y,masks,strict=True):
                        bit=1<<actual
                        vectors[actual][0 if m==bit else 2 if bit&m else 1]+=1
                    check(vectors==abl[title+'|'+text,key])
                    answers[rule]=vectors
                    c['matched_vectors']+=1
                    c[rule]+=passed(vectors)
            old=comb['адаптивный шаг, длительности не срабатывают',key]
            check(prior['329',key]==answers['physical/all'])
            check(prior['адаптивный шаг',key]==answers['adaptive/all'])
            check(comb['адаптивный шаг (сборка)',key]==answers['adaptive/all'])
            c['cad_comb']+=passed(old)
            for rule in ['relative','none']:
                v=answers['adaptive/'+rule]
                c['cad_changed_vectors_vs_'+rule]+=old!=v
                c['cad_changed_pass_vs_'+rule]+=passed(old)!=passed(v)
        report[name]=c
    return report


def early(local):
    root=local/'eve-20261230/series333g'
    seal=load(HERE/'seal333g.json')
    for f,pin in seal['files'].items():
        check(sha256((root/f).read_bytes()).hexdigest()==pin)
    schedule=load(root/'keys.json')
    logs={}
    for role in ('service','exercise'):
        for line in (root/(role+'.jsonl')).read_bytes().splitlines():
            action,key,value=json.loads(line)
            check((role,key,action) not in logs)
            logs[role,key,action]=value
    t={1:Counter(),2:Counter()}
    for meta,arms in schedule:
        check(sorted(arm for key,arm in arms)==[0,1,2])
        for key,arm in arms:
            if not arm:
                continue
            s=logs['service',key,'run']
            e=logs['exercise',key,'run']
            check(s[0]==e[0])
            mask=s[2][1][3]
            flushed=logs['service',key,'flushed']
            before=flushed<e[4]
            t[arm].update(n=1,early=before,exact=mask==meta[4],unknown=mask==63,
                          early_exact=before and mask==meta[4],early_unknown=before and mask==63)
    return dict(estimate_first=t[2],data_first=t[1])


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']))
    peer,local=map(Path,sys.argv[1:3])
    data=dict(archives=compare(peer,local),delivery=early(local))
    raw=(json.dumps(data,sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[3:]:
        with OUT.open('xb') as f:
            f.write(raw)
    check(OUT.read_bytes()==raw)
    print(sha256(raw).hexdigest())
