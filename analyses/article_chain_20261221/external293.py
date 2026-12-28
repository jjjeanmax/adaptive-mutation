"""Only public edit metadata and annotator counts. Output consists of aggregates."""
from bisect import bisect_left
from collections import Counter,defaultdict
import csv
from datetime import datetime
from fractions import Fraction
import io
import hashlib
from pathlib import Path
import struct
import sys
import urllib.request as h
import zlib

from capture221 import check,verify_or_write

OUT = Path(__file__).with_suffix('.json')
URL = 'https://zenodo.org/records/3341488/files/pan-wikipedia-vandalism-corpus-2010.zip?download=1'
PINS = {
 'edits.csv':'72d201d66c1114e596a438b650bf7409800b32100bbcf17d4b4d96937631359a',
 'gold-annotations.csv':'3201e3f7ddc8f59d97dde3187743f022ffe03a3d6eac4d0cf272f6f7291cbda8',
 'pan-wvc-10-readme.txt':'d4c9e0dadb8343aef3a8be78263bbd094cef385ca9b1907c7c635288b885e4f1'
}


def metadata():
    # Range containing only the two CSV tables and the description.
    start,end=449511473,451714781
    with h.urlopen(h.Request(URL,headers={'Range':f'bytes={start}-{end}'}),timeout=45) as f:
        check(f.status==206 and f.getheader('Content-Range')==f'bytes {start}-{end}/459448716')
        data=f.read(end-start+2)
    check(len(data)==end-start+1)
    out={}
    for name,p in (('edits.csv',start),('gold-annotations.csv',451632883),
                   ('pan-wvc-10-readme.txt',451711649)):
        pos=p-start
        sig,_,_,fmt,_,_,crc,cs,n,fn,ex=struct.unpack_from('<4s5H3I2H',data,pos)
        begin=pos+30+fn+ex
        check(sig==b'PK\x03\x04' and fmt==8 and data[pos+30:pos+30+fn].endswith(name.encode()))
        raw=zlib.decompressobj(-15).decompress(data[begin:begin+cs],9000000)
        check(len(raw)==n and zlib.crc32(raw)==crc and hashlib.sha256(raw).hexdigest()==PINS[name])
        out[name]=raw
    return out


def parse(files):
    def records(key):
        return csv.DictReader(io.StringIO(files[key].decode('utf8')))
    labels=defaultdict(list)
    for row in records('gold-annotations.csv'):
        y=row['class']
        yes,total=int(row['annotators']),int(row['totalannotators'])
        check(y in ('regular','vandalism') and 0<=yes<=total)
        labels[row['editid']].append((int(y=='vandalism'),yes,total))
    edits=defaultdict(list)
    for j,row in enumerate(records('edits.csv')):
        stamp=int(datetime.fromisoformat(row['edittime']).timestamp())
        edits[row['editid']].append((stamp,j,row['articleid'],row['oldrevisionid'],row['newrevisionid']))
    report=dict(edits=sum(map(len,edits.values())),annotations=sum(map(len,labels.values())),
                missing=len(edits.keys()-labels.keys()),excess=len(labels.keys()-edits.keys()),
                duplicate_edits=sum(len(x)>1 for x in edits.values()),
                duplicate_labels=sum(len(x)>1 for x in labels.values()))
    series=defaultdict(list)
    for k,x in edits.items():
        if len(x)==len(labels.get(k,()))==1:
            (at,j,page,u,v),=x
            (y,yes,n),=labels[k]
            check(page and u and v)
            series[page].append((at,j,y,n>=3 and n==yes,u,v))
    rows=[]
    for group in series.values():
        group.sort()
        t=[x[0] for x in group]
        out=[]
        for at,j,y,agree,u,v in group:
            begin=bisect_left(t,at)
            out.append((at,j,y,agree,u,v,begin-bisect_left(t,at-3600),begin-bisect_left(t,at-86400)))
        rows.append(out)
    report.update(pages=len(rows),same_time=sum(len(g)-len({x[0] for x in g}) for g in rows))
    return rows,report


def pairs(pages):
    for group in pages:
        best=None
        for i,x in enumerate(group):
            for y in group[i+1:]:
                if x[2]==y[2] or x[0]==y[0]:
                    continue
                rank=y[0]-x[0],x[0],x[1],y[1]
                if best is None or rank<best[0]:
                    best=rank,x,y
                break
        if best:
            yield best[1:]


def count(sample):
    return dict(n=len(sample),hour=sum(b[0]-a[0]<=3600 for a,b in sample),
                day=sum(b[0]-a[0]<=86400 for a,b in sample),
                consecutive=sum(a[5]==b[4] for a,b in sample),
                same_history=sum(a[6:]==b[6:] for a,b in sample),
                adverse_first=sum(a[2] for a,b in sample))


def assess(rows,strict):
    midpoint=sum(op(x[0] for g in rows for x in g) for op in (min,max))
    pages=[[x for x in g if not strict or x[3]] for g in rows]
    test=[[x for x in g if 2*x[0]>=midpoint] for g in pages]
    full=[x for g in pages for x in g]
    train=[x for x in full if 2*x[0]<midpoint]
    second=[x for g in test for x in g]
    sample=list(pairs(test))
    estimates={}
    for method in ('constant','recent'):
        def kind(x):
            return 0 if method=='constant' else min(2,x[7])
        stats={k:[0,0] for k in range(1 if method=='constant' else 3)}
        for x in train:
            stats[kind(x)][0]+=1
            stats[kind(x)][1]+=x[2]
        def forecast(x):
            n,c=stats[kind(x)]
            return Fraction(c+1,n+2)
        bins=defaultdict(lambda:[0,0,Fraction()])
        loss=Fraction()
        for x in second:
            p=forecast(x)
            cell=bins[int(p*10)]
            cell[0]+=1
            cell[1]+=x[2]
            cell[2]+=p
            loss+=(p-x[2])**2
        order=Counter()
        for a,b in sample:
            good,bad=(a,b) if b[2] else (b,a)
            x,y=forecast(good),forecast(bad)
            order['tie' if x==y else 'right' if x<y else 'wrong']+=1
        check(sum(order.values())==len(sample))
        estimates[method]=dict(train=stats,brier=float(loss/len(second)),
            ece=float(sum(abs(c-p) for n,c,p in bins.values())/len(second)),
            bins={k:[n,c,float(p)] for k,(n,c,p) in bins.items()},ranking=order)
    return dict(n=len(full),adverse=sum(x[2] for x in full),pages=sum(bool(x) for x in pages),
                train=len(train),test=len(second),test_adverse=sum(x[2] for x in second),
                pairs=count(list(pairs(pages))),test_pairs=count(sample),estimates=estimates)


def run():
    data,report=parse(metadata())
    return dict(source=URL,pins=PINS,quality=report,
                unanimous=assess(data,True),all=assess(data,False),
                phases=None,autonomy=None,delivery=None)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(OUT,run(),bool(sys.argv[1:])))
