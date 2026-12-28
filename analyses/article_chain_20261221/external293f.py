"""Only ZIP directory sizes and the public anonymous aggregate experiment."""
from collections import Counter,defaultdict
import hashlib
import io
import sys
import zipfile
import urllib.request as h

import external293 as prior
from external293 import check,verify_or_write

OUT=prior.OUT.with_name('external293f.json')
CENTRAL='c393a4affc1cbd86fa0d1a824c46dbfc1ba30112ed23548c799b71a3b4eb696f'
FIELDS=('page','sign','delta','delta_history','delta_history_size')


def sizes():
    header='bytes=451714782-459448715'
    with h.urlopen(h.Request(prior.URL,headers={'Range':header}),timeout=60) as f:
        check(f.status==206 and f.getheader('Content-Range')=='bytes 451714782-459448715/459448716')
        raw=f.read(7740000)
    check(hashlib.sha256(raw).hexdigest()==CENTRAL)
    out={}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for i in z.infolist():
            if '/article-revisions/' in i.filename and not i.is_dir():
                name=i.filename.rsplit('/',1)[1].removesuffix('.txt')
                check(name.isdigit() and name not in out)
                out[name]=i.file_size
    return out


def features(x,table):
    u,v=x[4:6]
    change=table[v]-table[u]
    return (0,(change>0)-(change<0),change,(change,*x[6:]),(change,*x[6:],table[u]))


def report(rows,table,strict):
    cells={name:Counter() for name in FIELDS}
    missing=0
    for group in rows:
        wanted=[x for x in group if not strict or x[3]]
        if not wanted:
            continue
        examples=list(prior.pairs([wanted]))
        g=[x for x in wanted if x[4] in table and x[5] in table]
        missing+=len(wanted)-len(g)
        keys={x[1]:features(x,table) for x in g}
        for j,name in enumerate(FIELDS):
            out=cells[name]
            if examples:
                left,right=examples[0]
                out['initial_pairs']+=1
                if left[1] in keys and right[1] in keys:
                    out['covered']+=1
                    if keys[left[1]][j]==keys[right[1]][j]:
                        out['initial_matches']+=1
            mixed=defaultdict(Counter)
            for x in g:
                mixed[keys[x[1]][j]][x[2]]+=1
            pairs=sum(min(r[0],r[1]) for r in mixed.values())
            out.update(pages=int(pairs>0),disjoint=pairs,edits=len(g))
            if name=='delta':
                out['zero_change_pairs']+=min(mixed[0][q] for q in (0,1))
                out['nonzero_change_pairs']+=pairs-min(mixed[0][q] for q in (0,1))
    for k in ('initial_matches','disjoint','pages'):
        seq=[cells[j][k] for j in FIELDS]
        check(seq==sorted(seq,reverse=True))
    return dict(missing=missing,levels=cells)


def run():
    data,d=prior.parse(prior.metadata())
    check(not d['same_time'])
    for_check=dict(source=prior.URL,pins=prior.PINS,quality=d,unanimous=prior.assess(data,True),
        all=prior.assess(data,False),phases=None,autonomy=None,delivery=None)
    verify_or_write(prior.OUT,for_check,False)
    table=sizes()
    out=dict(central=CENTRAL,revisions=len(table))
    for name in ('unanimous','all'):
        out[name]=report(data,table,name=='unanimous')
        check(out[name]['levels']['page']['initial_pairs']==for_check[name]['pairs']['n'])
    return out


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(OUT,run(),bool(sys.argv[1:])))
