"""Anonymous totals only. Verify each public blob before reading the annotation."""
import csv
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha1
import io
import json
from pathlib import Path
import subprocess
from urllib.parse import quote, urlsplit

PIN='c6354fcfd5cd0156222e1fd1eb0d30887769da88'
REPO='cn-eveer/Agentic-PRs-Analysis'


def check(ok):
    if not ok:
        raise ValueError('source or projection mismatch')


def fetch(url):
    return subprocess.check_output(['curl','-q','-fsS','--max-time','35',url])


def load(entry):
    path=entry['path']
    raw=fetch('https://raw.githubusercontent.com/'+REPO+'/'+PIN+'/'+quote(path))
    check(len(raw)==entry['size'])
    check(sha1(f'blob {len(raw)}\0'.encode()+raw).hexdigest()==entry['sha'])
    return path.split(' - ')[-1].split('/')[-1],list(csv.DictReader(io.StringIO(raw.decode('utf-8-sig'))))


def tables():
    tree=json.loads(fetch(f'https://api.github.com/repos/{REPO}/git/trees/{PIN}?recursive=1'))
    check(not tree['truncated'] and tree['sha']==PIN)
    names=[p for p in tree['tree'] if p['path'].endswith('.csv') and ' Summary' not in p['path']]
    with ThreadPoolExecutor(3) as pool:
        return dict(pool.map(load,names))


def label(v):
    x=v['Decision']
    return 'Human intervention' if x=='Human intervation' else x


def reliable(a,b,main):
    x,y=[{v['id']:v for v in group} for group in (a,b)]
    check(x.keys()==y.keys() and len(x)==len(a)==len(b))
    result=dict(n=len(x),shared=len(main & x.keys()))
    for kind,func in (('raw',lambda v:v['Decision']),('clean',label)):
        hits=sum(func(x[k])==func(y[k]) for k in x)
        freq,greq=[Counter(map(func,group)) for group in (a,b)]
        expected=sum(v*greq[k] for k,v in freq.items())/len(x)**2
        result[kind]=[hits,round((hits/len(x)-expected)/(1-expected),6)]
    return result


def compare(samples,tag):
    approved=tag=='Approved'
    manual=samples[tag+'.csv']
    panel=samples['manual_check_'+('accepted' if approved else 'rejected')+'.csv']
    extra=samples['sample_check_'+('accepts' if approved else 'rejected')+'.csv']
    ref={p['id']:p for p in panel+extra}
    check(len(ref)==len(panel)+len(extra))
    good=[]
    for p in manual:
        key=p['id']
        check(ref[key]['agent']==p['agent'])
        if ref[key]['html_url']==p['html_url']:
            good.append(p)
    by_topic=defaultdict(Counter)
    refs={v['id'] for v in manual}
    check(len(refs)==len(manual))
    for p in good:
        if label(p) in ('None','Unknown'):
            continue
        path=urlsplit(p['html_url']).path.strip('/').split('/')
        check(len(path)==4 and path[2]=='pull')
        by_topic[p['agent'],tuple(v.lower() for v in path[:2])][label(p)]+=1
    counts=list(by_topic.values())
    rated=[samples[('Approved' if approved else 'Rejected')+'-PRs_Coder'+str(i)+'.csv']
           for i in ((3,4) if approved else (1,2))]
    return dict(n=len(refs),urls=len({v['html_url'] for v in manual}),
                labels=Counter(map(label,manual)),matched=len(good),
                labels_matched=Counter(map(label,good)),
                agreement=reliable(*rated,refs),groups=len(counts),
                mixed=sum(len(v)>1 for v in counts),
                mixed_rows=sum(v.total() for v in counts if len(v)>1),
                different_pairs=sum((v.total()**2-sum(w*w for w in v.values()))//2 for v in counts),
                errors_at_least=sum(v.total()-max(v.values()) for v in counts))


if __name__=='__main__':
    source=tables()
    for field in ('id','html_url'):
        check(not {v[field] for v in source['Approved.csv']}&
              {v[field] for v in source['Reject.csv']})
    result={k:compare(source,k) for k in ('Approved','Reject')}
    print(result)
    path=Path(__file__).with_name('external412.json')
    if path.exists():
        check(json.loads(path.read_bytes())==result)
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
