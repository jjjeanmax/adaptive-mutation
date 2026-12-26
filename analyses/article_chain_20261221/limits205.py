"""Oracle bounds on prior service descriptions. Nothing is used as a predictor."""
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
import sys

import bounds204 as base
import score204
from bounds204 import (HERE, LIMIT, Intake, Query, Link, Work,
                       archives, b, c, check, digest, save)

COLUMNS = ('q0','q1','control201','control204','synthetic_second',
           'first_q1','second201','second204')
VIEWS = ('no_bit','second_only','remember_first')
FIRST = (('GET',0,0,False,200),)
AB = (('GET',1,1,False,None),)


def descriptions(batches,paths,codes):
    """Provide an ideal bit only from the first closed group of the segment."""
    batches = list(batches)
    histories = iter(base.observations(batches,codes))
    previous = {}
    for tick,batch in batches:
        for j,item,_ in batch:
            k = item.query.before
            idx,(full,_) = next(histories)
            check(j==idx)
            prior,now = full
            bit = None
            if prior and prior[0]==FIRST:
                first = previous[k]
                check(0<tick-first[0]<=LIMIT)
                bit = first[1]
                check(type(bit) is bool)
            visible = bit if prior==(FIRST,) and now==AB else None
            yield j,(full,(full,visible),(full,bit))
        # Never inspect another member of this group when issuing a view.
        update = {}
        for j,item,link in batch:
            k = item.query.before
            old = previous.get(k)
            if old is not None and tick-old[0]<=LIMIT:
                bit = old[1]
            else:
                bit = (item.query.method=='GET' and codes[j]==200
                       and paths[j] in ('/','/info'))
            # A chain of simultaneous rotations can only extend an existing
            # first group along its root. Transfer this below after closure.
            update.setdefault(k,[]).append((bit,link.after))
        targets = {v for k,rows in update.items() for _,v in rows if v!=k}
        for k in update.keys()-targets:
            bit = update[k][0][0]
            while k in update:
                out = next((name for _,name in update[k] if name!=k),k)
                if out==k:
                    break
                k = out
            previous[k] = tick,bit
    check(next(histories,None) is None)


def archive(root):
    for rec in archives.m.source(root):
        raw = archives.m.incoming(rec)
        trace = dict(descriptions(c.r.batches(raw),
                                  [row[1][2][1] for row in raw],
                                  [row[2][1] for row in raw]))
        refs = b.reference(rec)
        first = b.firsts(rec,refs)
        check(len(trace)==len(raw)==len(refs))
        for j,row in enumerate(refs):
            if row[3] in (0,1):
                yield trace[j],row[3],5 if row[3]==1 and j in first else None


def controls():
    for index,name,seal in ((2,'live201',base.score201.SEAL),(3,'live204',score204.RAW)):
        check(digest(HERE/(name+'.json'))==seal)
        records = c.read(name)['records']
        check(len(records)==128)
        for seq in records:
            check(len(seq)==4)
            batches = []
            for j,(key,_,_,run) in enumerate(seq):
                w = Work(*key)
                line = str(w.version)
                item = Intake(Query(str(j),line,w.resource,'GET'),w.service)
                tick = run[0][index-2]
                batches.append((tick,((j,item,Link(str(j),line)),)))
            for j,views in descriptions(batches,[None]*4,[200]*4):
                yield views,index,index+4 if j==1 else None


def hypothetical():
    # The first read supplies history only. Score only the second.
    batches = []
    for j in (0,1):
        field = Intake(Query(str(j),'work',j,'GET'),j)
        batches.append((j+1,((j,field,Link(str(j),'work')),)))
    views = dict(descriptions(batches,['/info',None],[200,200]))[1]
    check(views[1]==(((FIRST,),AB),True))
    return [(views,4,None)]*128


def partition(rows,view):
    groups = defaultdict(Counter)
    for features,source,subset in rows:
        counts = groups[features[view]]
        counts[source] += 1
        if subset is not None:
            counts[subset] += 1
    return [tuple(x[j] for j in range(len(COLUMNS))) for x in groups.values()]


def assess(rows):
    mixed = sorted(row for row in rows if row[1] and row[0]+sum(row[2:5]))
    check(len(mixed)<=10)
    totals = [sum(x) for x in zip(*rows,strict=True)]
    pure = [n-sum(x[j] for x in mixed) for j,n in enumerate(totals)]
    limits = [n//20 for n in totals]
    targets = [(4*n+4)//5 for n in totals]
    counts = Counter()
    best = {}
    for choices in product((1,2,3),repeat=len(mixed)):
        right = pure.copy()
        excluded = [0]*len(COLUMNS)
        for row,decision in zip(mixed,choices,strict=True):
            for j,n in enumerate(row):
                bit = 2 if j in (1,5) else 1
                right[j] += n*(bit==decision)
                excluded[j] += n*(not (bit&decision))
        counts['enumerated'] += 1
        if any(e>n for e,n in zip(excluded,limits,strict=True)):
            continue
        hits = [a>=b for a,b in zip(right,targets,strict=True)]
        for label,valid in [('safe',True),('archive',all(hits[:2])),
                            ('archive_first',all(hits[:2]) and hits[5]),
                            ('joint',all(hits[:6]))]:
            if valid:
                counts[label] += 1
                maxima = best.setdefault(label,{})
                for k,v in zip(COLUMNS,right,strict=True):
                    maxima[k] = max(maxima.get(k,0),v)
    return dict(cells=len(rows),mixed=mixed,totals=totals,limits=limits,targets=targets,
                counts=counts,maxima=best,joint=bool(counts['joint']))


def report(root):
    observed = list(archive(root))+list(controls())
    extra = hypothetical()
    results = {}
    for i,view in enumerate(VIEWS):
        for label,sample in [('old',observed),('with_check',observed+extra)]:
            row = assess(partition(sample,i))
            check(row['totals']==[4337,760,512,512,len(sample)-len(observed),28,128,128])
            results[f'{view}/{label}'] = row
    old = c.read('bounds204')['results']['full']['both']
    compare = results['no_bit/old']
    check([list(x[:4])+[x[5]] for x in compare['mixed']]==old['mixed'])
    check(compare['maxima']['archive']['first_q1']==old['maxima']['archive_first_safe']['first'])
    return dict(results=results,columns=COLUMNS,archive=archives.m.PUBLIC_SHA,
                control201=base.score201.SEAL,control204=score204.RAW,
                pins={p.name:digest(p) for p in (Path(__file__),HERE/'PLAN205.md',
                      HERE/'bounds204.py',HERE/'bounds204.json',HERE/'measure138.py')},
                live_delivery=None,external_incidents=None)


if __name__=='__main__':
    save('limits205',report(Path(sys.argv[1])),sys.argv[2:])
