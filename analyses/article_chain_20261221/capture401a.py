"""Prospective features on retrospective metadata. No release content or users."""
import csv
from collections import Counter
import json
from datetime import datetime
import re
from pathlib import Path
import subprocess
import sys
import time
from urllib.request import urlopen


HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path[:0]=[str(HERE),str(LAB)]
from phase_publication_window import Publication,notices
from capture400b import digest, require

HOG=('posthog-js','posthog-node','posthog-react-native','posthog-docusaurus',
     'posthog-react-native-session-replay','@posthog/agent','@posthog/ai','@posthog/cli')
ZAP=[
    "@zapier/ai-actions",
    "@zapier/ai-actions-react",
    "@zapier/babel-preset-zapier",
    "@zapier/browserslist-config-zapier",
    "@zapier/eslint-plugin-zapier",
    "@zapier/mcp-integration",
    "@zapier/secret-scrubber",
    "@zapier/spectral-api-ruleset",
    "@zapier/stubtree",
    "@zapier/zapier-sdk",
    "zapier-async-storage",
    "zapier-platform-cli",
    "zapier-platform-core",
    "zapier-platform-legacy-scripting-runner",
    "zapier-platform-schema"
]
RULES='RDMPB'
MODES={'full':{},'lag':{'lag':60000},**{'loss'+str(i):{'drop':i} for i in range(4)}}


def ms(stamp):
    dt=datetime.fromisoformat(stamp)
    require(dt.tzinfo is not None,'zone')
    return round(dt.timestamp()*1000)


def boundaries(date):
    return ms('2025-'+date+'T00:00:00Z')


def get(url):
    for i in range(3):
        try:
            with urlopen(url,timeout=24) as res:
                require(res.status==200 and res.geturl()==url,'response')
                b=res.read(48*1024*1024+1)
                require(len(b)<=48*1024*1024,'metadata size')
                return b
        except OSError:
            if i==2:
                raise
            time.sleep(i+1)


def collect():
    events=[]
    seen={}
    for provider,names in (('posthog',HOG),('zapier',ZAP)):
        for name in sorted(names):
            meta=json.loads(get('https://registry.npmjs.org/'+name.replace('/','%2f')))
            require(meta['name']==name and isinstance(meta['time'],dict),'package')
            seen[name]=0
            for number,stamp in meta['time'].items():
                if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',number):
                    continue
                if '2025-09-01'<=stamp[:10]<'2025-12-01':
                    t=ms(stamp)
                    require(boundaries('09-01')<=t<boundaries('12-01'),'range')
                    events.append(Publication(t,provider,name,tuple(map(int,number.split('.')))))
                    seen[name]+=1
            del meta
        print('Read metadata for',len(names),'packages',flush=True)
    require(len(seen)==23,'cohort')
    return sorted(events)


def adjudicate():
    owner=set()
    for name,numbers in zip(HOG,['1.297.3','4.18.1 5.13.3 5.11.3','4.11.1',
                                '2.0.6','1.2.2','1.24.1','7.1.2','0.5.15'],strict=True):
        owner.update((name,v) for v in numbers.split())
    link=('https://raw.githubusercontent.com/DataDog/indicators-of-compromise/'
          '33e44afbb1b72f3da4f990096d216a44a28c7b72/shai-hulud-2.0/shai-hulud-2.0.csv')
    raw=get(link).decode('utf-8')
    data=list(csv.reader(raw.splitlines()))
    require(data[0]==['package_name','package_version'],'labels')
    require({n for n,_ in data[1:] if n.startswith(('@zapier/','zapier-'))}==set(ZAP),'zapier')
    lab={(n,v) for n,v in data[1:] if n in HOG or n in ZAP}
    return owner,lab


def identify(e):
    return e.name,'.'.join(map(str,e.version))


def bucket(rows,predict):
    return dict(n=len(rows),names=len({e.name for e in rows}),
                alerts={k:dict(zip(RULES,[sum(m[e][j] for e in rows) for j in range(5)]))
                        for k,m in predict.items()})


def score(events,predict):
    owner,lab=adjudicate()
    labels={'owner':owner,'both':owner&lab,'union':owner|lab,
            'vendor_h':{x for x in lab if x[0] in HOG},
            'vendor_z':{x for x in lab if x[0] in ZAP}}
    evaluated=[e for e in events if e.ms>=boundaries('09-02')]
    require(len({identify(e) for e in evaluated})==len(evaluated),'identity')
    results={}
    for key,ids in labels.items():
        cohort=[e for e in evaluated if identify(e) in ids]
        results[key]=dict(expected=len(ids),missing=len(ids)-len(cohort),
                          day=sum(boundaries('11-24')<=e.ms<boundaries('11-25') for e in cohort),
                          **bucket(cohort,predict))
    for provider in ('posthog','zapier'):
        prior=[e for e in evaluated if e.provider==provider and e.ms<boundaries('11-01')]
        results[provider+'_earlier']=bucket(prior,predict)
    conflicts=[]
    latest=[]
    first=[]
    cases=[]
    ties=0
    for name in HOG:
        affected=[e for e in evaluated if e.name==name and identify(e) in owner]
        safe=[e for e in evaluated if e.name==name and
              ms('2025-11-24T09:30:00Z')<e.ms<boundaries('11-26')]
        if not affected or not safe:
            continue
        if any(identify(e) in labels['union'] for e in safe):
            conflicts.append(name)
            continue
        ties+=int(len(affected)>1 and affected[1].ms==affected[0].ms)
        require(affected[0].ms<safe[0].ms,'order')
        cases.append(affected[0])
        latest.append(safe[-1])
        first.append(safe[0])
    pairs=dict(tied_first=ties,affected=bucket(cases,predict),conflicts=len(conflicts))
    for label,comparators in [('last',latest),('first',first)]:
        def table(m,j):
            # Neither flagged, only later, only affected, both.
            c=Counter(2*int(m[e][j])+int(m[z][j])
                      for e,z in zip(cases,comparators,strict=True))
            return [c[i] for i in range(4)]
        pairs[label]=dict(**bucket(comparators,predict),
            matched={k:{rule:table(m,j) for j,rule in enumerate(RULES)} for k,m in predict.items()})
    return dict(results=results,pairs=pairs,labels=digest([sorted(owner),sorted(lab)]))


def main():
    seal_file=HERE/'seal401a.json'
    target=HERE/'results401a.json'
    require(not seal_file.exists() and not target.exists() and not sys.argv[1:],'existing')
    events=collect()
    pred={k:dict(zip(events,notices(events,**v),strict=True)) for k,v in MODES.items()}
    def signature():
        return digest({k:[m[e] for e in events] for k,m in pred.items()})
    seal=dict(program=subprocess.check_output(['git','rev-parse','HEAD'],cwd=HERE,text=True).strip(),
              cases=len(events),inputs=digest(events),forecasts=signature())
    print(json.dumps(seal),flush=True)
    for _ in range(1800):
        if seal_file.exists():
            prior=subprocess.run(['git','show','HEAD:./seal401a.json'],cwd=HERE,capture_output=True)
            if prior.returncode==0 and json.loads(prior.stdout)==seal:
                break
        time.sleep(1)
    else:
        raise TimeoutError('no matching seal')
    result=score(events,pred)
    require(digest(events)==seal['inputs'] and signature()==seal['forecasts'],'mutated')
    with target.open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=1)
        f.write('\n')
    print(result['pairs']['last']['matched']['full'])


if __name__=='__main__':
    main()
