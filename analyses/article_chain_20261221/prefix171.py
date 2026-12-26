"""Passive identifiability on fixed GUIDE pairs. Counts only. No training."""
from collections import Counter, defaultdict
import csv
from hashlib import file_digest,sha256
import json
from pathlib import Path
import sys

import holdout171 as h
from holdout171 import ctx,check,old,TP,BP
from guide import stamp_of

SOURCE = '5fdb6ce1c313378ffc83da22dc379aedd47e92a194fd9402b1d64d1b1264612a'
OUTPUT = h.HERE/'prefix171.json'
WINDOWS = (('first',0),('250ms',250000),('60s',60000000),('1h',3600000000),('all',None))


def select(path):
    raw = h.OUTPUT.read_bytes().replace(b'\r\n',b'\n')
    check(sha256(raw).hexdigest()==SOURCE,'171 output changed')
    locked = json.loads(raw)
    # Recreate pairs without recomputing the historical model. Empty masks
    # affect only its obsolete decision outputs, never the disjoint pairing.
    organizations,labels = ctx.read(path)
    fixed = json.loads(OUTPUT.read_bytes())['groups'] if OUTPUT.exists() else None
    sides,hashes = {},{}
    for side in ('control','test'):
        lock,pairs,*_ = h.prepare(organizations,defaultdict(lambda:3),side)
        reference = locked['lock']['groups'][side]
        check(all(lock[k]==reference[k] for k in lock if k!='sha256'),'pair count drift')
        mixed = [(a,b) if labels[a]==TP else (b,a) for a,b in pairs
                 if {labels[a],labels[b]}=={TP,BP}]
        check(len(mixed)==locked['results'][side]['mixed'],'wrong pair count')
        hashes[side] = dict(original=reference['sha256'],
                            mixed=sha256(json.dumps(mixed,separators=(',',':')).encode()).hexdigest())
        if fixed is not None:
            check(hashes[side]==fixed[side],'pair membership drift')
        sides[side] = mixed
    return sides,hashes


def extract(path,selected):
    lines = defaultdict(list)
    other,skip = {},set()
    with path.open(encoding='utf-8-sig',newline='') as f:
        reader = csv.reader(f,strict=True)
        header = next(reader)
        fields = {kind:header.index(name) for kind,name in old.FIELDS.items()}
        indices = [header.index(k) for k in ('Category','MitreTechniques','EntityType','EvidenceRole')]
        for row in reader:
            org = int(row[1])
            kind = row[indices[2]]
            if h.base.sample(org)=='fit':
                for name,col in fields.items():
                    value = row[col]
                    if name!=kind and value and other.setdefault((name,value),org)!=org:
                        skip.add((name,value))
                continue
            key = org,int(row[2])
            if key not in selected:
                continue
            obj = (kind,row[fields[kind]]) if kind in fields and row[fields[kind]].strip() else None
            # IDs only support equality within one case. Never expose their values.
            lines[key].append((stamp_of(row[4]),row[3],tuple(row[i] for i in indices),obj,row[5],row[6]))
    with path.open('rb') as f:
        check(file_digest(f,'sha256').hexdigest()==h.base.SHA,'different CSV')
    check(lines.keys()==selected,'lost case')
    return lines,skip

def canonical(rows,skip):
    # Buckets keep only ordinal positions. Pseudonyms disappear after grouping.
    rank = {t:i for i,t in enumerate(sorted({r[0] for r in rows}))}
    alerts,objects,detectors,titles = (defaultdict(list) for _ in range(4))
    plain = []
    for t,alert,token,obj,det,title in rows:
        obj = None if obj in skip else obj
        atom = (rank[t],token,int(obj is not None))
        plain.append(atom)
        alerts[alert].append(atom)
        if obj:
            objects[obj].append(atom)
        detectors[det].append(atom)
        titles[title].append(atom)
    def groups(index):
        return tuple(sorted(tuple(sorted(v)) for v in index.values()))
    # Identity-free, invariant under relabeling any opaque key.
    return (tuple(sorted(plain)),groups(objects),groups(alerts),groups(detectors),groups(titles))


def profiles(rows,skip):
    ticks = sorted({r[0] for r in rows})
    out = {}
    for name,delay in WINDOWS:
        prefix = [r for r in rows if delay is None or r[0]<=ticks[0]+delay]
        out[name] = canonical(prefix,skip)
    return out


def bounds(edges):
    """Even a different descriptor does not ensure a consistent decision.
    Compute exact oracle maxima on small disconnected components separately.
    """
    loops = sum(x==y for x,y in edges)
    arcs = Counter((x,y) for x,y in edges if x!=y)
    neighbors = defaultdict(set)
    for x,y in arcs:
        neighbors[x].add(y)
        neighbors[y].add(x)
    best = 0
    while neighbors:
        stack,part = [next(iter(neighbors))],set()
        while stack:
            x = stack.pop()
            if x not in part:
                part.add(x)
                stack.extend(neighbors.pop(x))
        order = {x:i for i,x in enumerate(part)}
        inner = [(1<<order[x],1<<order[y],w) for (x,y),w in arcs.items() if x in part]
        positive = {a for a,_,_ in inner}
        negative = {b for _,b,_ in inner}
        free = list(positive&negative)
        check(len(free)<22,'component too large')
        fixed = sum(positive-negative)
        peak = 0
        for code in range(1<<len(free)):
            mask = fixed + sum(b for i,b in enumerate(free) if code>>i&1)
            peak = max(peak,sum(w for x,y,w in inner if x&mask and not y&mask))
        best += peak
    check(0<=best<=len(edges)-loops,'invalid bound')
    return dict(same=loops,distinct=len(edges)-loops,oracle_both=best)


def summarize(pairs,data,skip):
    values = {k:profiles(data[k],skip) for pair in pairs for k in pair}
    windows = {}
    earliest = Counter()
    for a,b in pairs:
        changed = next((name for name,_ in WINDOWS if values[a][name]!=values[b][name]),'never')
        earliest[changed]+=1
    for name,_ in WINDOWS:
        edges = [(values[a][name],values[b][name]) for a,b in pairs]
        windows[name] = bounds(edges)
    first = Counter()
    for a,b in pairs:
        x,y = values[a]['first'],values[b]['first']
        for field,l,r in zip(('multiplicity','object_roles','alerts','detectors','titles'),x,y,strict=True):
            first[field] += int(l!=r)
        first['alert_count'] += int(len(x[2])!=len(y[2]))
        first['row_count'] += int(len(x[0])!=len(y[0]))
    rows = [r for pair in pairs for k in pair for r in data[k]]
    times = Counter()
    for pair in pairs:
        for k in pair:
            stamps = sorted({r[0] for r in data[k]})
            if len(stamps)>1:
                times[stamps[1]-stamps[0]]+=1
    return dict(pairs=len(pairs),windows=windows,first_structure=first,first_difference=earliest,
                records=len(rows),fractional_second_rows=sum(r[0]%1000000!=0 for r in rows),
                rows_removed_placeholder=sum(r[3] in skip for r in rows),
                cases_with_later_stamp=sum(times.values()),min_next_us=min(times,default=None))


def analyze(sides,hashes,data,skip):
    result = {k:summarize(pairs,data,skip) for k,pairs in sides.items()}
    return dict(source=h.base.SHA,selection=SOURCE,groups=hashes,results=result,
                filtered_tokens=len(skip),task_validation=None,arrival_times=None)


def run(sides,hashes,data,skip,write):
    content = json.dumps(analyze(sides,hashes,data,skip),sort_keys=True,indent=2)+'\n'
    if write:
        with OUTPUT.open('x',encoding='utf-8',newline='\n') as f:
            f.write(content)
    check(OUTPUT.read_text(encoding='utf-8')==content,'summary drift')
    print(sha256(content.encode()).hexdigest())


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'bad arguments')
    path = Path(sys.argv[1])
    sides,hashes = select(path)
    data,skip = extract(path,{k for pairs in sides.values() for pair in pairs for k in pair})
    run(sides,hashes,data,skip,bool(sys.argv[2:]))
