"""Aggregate evaluation of SOC alert labels only, OSF 4KB5D. No task/phase claims."""
from collections import Counter, defaultdict
import csv
from datetime import datetime
from fractions import Fraction
from hashlib import sha256
from io import BytesIO, TextIOWrapper
import json
from pathlib import Path
import sys
from urllib.request import urlopen
from zipfile import ZipFile

from bari91 import bounds

URL = 'https://osf.io/download/y7su5/'
SHA = 'dec651717344be3e47fea5941fedd5853c32f6609323b580fc3716a1e2da23f1'
SIZE = 5689936
CSV = 'soc_alerts_100000.csv'
FEATURES = ('device_type','protocol','source_zone','destination_zone')
LABEL = 'expert_false_positive_label'
NAMES = ('fixed_30pct','train_rate','device_protocol','with_zones')


def require(condition):
    if not condition:
        raise ValueError('inconsistent alert package')


def source():
    with urlopen(URL,timeout=60) as response:
        blob=response.read(SIZE+1)
    require(len(blob)==SIZE and sha256(blob).hexdigest()==SHA)
    with ZipFile(BytesIO(blob)) as archive:
        require(archive.namelist().count(CSV)==1 and archive.getinfo(CSV).file_size==30795321)
        with archive.open(CSV) as f, TextIOWrapper(f,encoding='utf-8-sig',newline='') as text:
            yield from csv.DictReader(text)


def ingest(rows):
    # Every analytic row is projected before fitting. IDs never enter the models.
    counts=Counter()
    ids=set()
    cells=defaultdict(list)
    triplets=Counter()
    mismatches=0
    data=[]
    first=last=None
    for r in rows:
        t=datetime.fromisoformat(r['timestamp'])
        require(t.tzinfo is None and t.year==2025 and t.month<=6 and (last is None or t>=last))
        if first is None:
            first=t
        last=t
        site=r['soc_environment']
        token=r['triplet_id']
        ident=r['alert_id']
        require(ident and ident not in ids and site and token and r[LABEL] in ('0','1'))
        ids.add(ident)
        y=int(r[LABEL])
        x=tuple(r[k] for k in FEATURES)
        require(all(x))
        data.append((site,t.month,x,y))
        counts[site,y]+=1
        hour=int(r['hour_index'])
        mismatches+=int(hour!=(t-datetime(2025,1,1)).days*24+t.hour)
        cells[token,hour].append(int(r['alert_count_in_triplet_hour']))
        triplets[token]+=1
    require(len(ids)==100000 and len(counts)==8)
    return data,dict(n=len(data),days_in_span=(last.date()-first.date()).days+1,
                     by_site={s:[counts[s,0],counts[s,1]] for s,_ in counts},
                     distinct_triplets=len(triplets),repeat_triplets=sum(n>1 for n in triplets.values()),
                     distinct_hour_keys=len(cells),hour_index_mismatch=mismatches,
                     declared_hour_count_mismatch=sum(value!=len(v) for v in cells.values() for value in v))


def model(train):
    tables=[defaultdict(Counter) for _ in range(3)]
    for x,y in train:
        for i,k in enumerate((0,2,4)):
            tables[i][x[:k]][y]+=1
    base=tables[0][()]
    require(base.total()>0)
    def score(x):
        p=Fraction(base[1],base.total())
        estimates=[Fraction(3,10),p]
        for table,k in zip(tables[1:],(2,4)):
            c=table.get(x[:k],Counter())
            p=(c[1]+20*p)/(20+c.total())
            estimates.append(p)
        return tuple(estimates)
    return score


def metric(hist):
    n=sum(hist.values())
    require(n>0)
    brier=Fraction()
    bins=defaultdict(Fraction)
    for (p,y),count in hist.items():
        require(0<=p<=1 and y in (0,1))
        brier+=count*(p-y)**2
        bins[min(9,int(10*p))]+=count*(p-y)
    ece=sum(map(abs,bins.values()))/n
    return dict(n=n,brier=str(brier/n),ece=str(ece))


def summarize(counters):
    return {name:metric(c) for name,c in zip(NAMES,counters,strict=True)}


def fold(data,site):
    train=[(x,y) for s,m,x,y in data if m<=4 and s!=site]
    test=[(x,y) for s,m,x,y in data if m==6 and s==site]
    score=model(train)
    levels=[Counter() for _ in NAMES]
    for x,y in test:
        for h,p in zip(levels,score(x),strict=True):
            h[p,y]+=1
    report=dict(train=len(train),test=len(test),test_fp=sum(y for _,y in test),metrics=summarize(levels))
    return levels,report


def compare(rows):
    data,checks=ingest(rows)
    records={}
    total=[Counter() for _ in NAMES]
    sites=sorted(set(s for s,_,_,_ in data))
    require(len(sites)==4)
    for site in sites:
        levels,records[site]=fold(data,site)
        for t,h in zip(total,levels,strict=True):
            t.update(h)
    june=bounds([((s,)+x,y) for s,m,x,y in data if m==6])
    require(june['n']==sum(r['test'] for r in records.values()))
    return dict(source_sha256=SHA,checks=checks,by_site=records,
                june_by_site_and_features=june,pooled=summarize(total))


def main():
    report=compare(source())
    path=Path(__file__).with_suffix('.json')
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(report,f,indent=2,sort_keys=True)
            f.write('\n')
    else:
        require(len(sys.argv)==1 and json.loads(path.read_bytes())==report)
    print(report['checks'])
    print(report['june_by_site_and_features'])
    for k,item in list(report['by_site'].items())+[('pooled',dict(metrics=report['pooled']))]:
        print(k,[(name,*[round(float(Fraction(row[m])),8) for m in ('brier','ece')])
                 for name,row in item['metrics'].items()])


if __name__=='__main__':
    main()
