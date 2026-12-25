"""Audit published OSM-Reverts changeset labels and the size of matched sets.

No identities, text, coordinates or object IDs are output.
"""
from collections import Counter, defaultdict
from datetime import datetime
import csv
import hashlib
import io
import json
from pathlib import Path
import sys

PINS = {
    'ovid_labels.tsv': 'f3fb71d7676858af643b23c9428ce7804dfaa36350fe12c0fcce45ced9d66a80',
    'changeset_features.tsv': '907adf120a6a9c581e2480e63495169a0b11c65d219d3e8a9802cd8f274ca519',
    'labels.tsv': '17e32508b8947ac6ebae9ede47e8692349e9460ac50559d8ae35713b55db5a46',
    'edits.tsv': '03f07b852f0ec39d328531cd8108d4fbab9ea8040ba16b96a118071eb4f9ff94',
    'changesets.csv': '07c01b76f60ed7c110f20ffd5850054b5a38d293a88a98f5b4f0cb6a1c7af8ba',
}


def require(ok):
    if not ok:
        raise ValueError('inconsistent release')


def load(root, name):
    buf = (root/name).read_bytes()
    require(hashlib.sha256(buf).hexdigest()==PINS[name])
    return list(csv.DictReader(io.StringIO(buf.decode('utf-8')),
                               delimiter=',' if name.endswith('.csv') else '\t'))


def unique(rows):
    by_key = {row['changeset']: row for row in rows}
    require(len(by_key)==len(rows) and all(k.isdigit() for k in by_key))
    return by_key


def read_labels(rows):
    return {k: {'true':1,'false':0}[v['label'].lower()] for k,v in unique(rows).items()}


def stamp(value):
    t = datetime.fromisoformat(value)
    require(t.utcoffset() is not None and t.microsecond==0)
    return t


def signatures(edits):
    first = min(t for t,_,_ in edits)
    for name in ('first','full'):
        counts = Counter((obj,act) for t,obj,act in edits if name=='full' or t==first)
        yield name+'/verbs',tuple(sorted(set(act for _,act in counts)))
        yield name+'/types',tuple(sorted(counts))
        yield name+'/counts',tuple(sorted(counts.items()))


def ceiling(cells):
    # For each signature choose negative, positive or unresolved. Keep
    # (correct negative, correct positive, excluded negative, excluded positive).
    n,p = (sum(x[i] for x in cells) for i in (0,1))
    require(n and p)
    pairs = sum(min(a,b) for a,b in cells)
    ach = {(0,0,0,0)}
    for a,b in cells:
        if not min(a,b):  # Predict the sole label. Other choices cannot improve either limit.
            ach = {(x+a,y+b,z,w) for x,y,z,w in ach}
            continue
        extend = set(ach)
        for x,y,z,w in ach:
            if 20*(w+b)<=p:
                extend.add((x+a,y,z,w+b))
            if 20*(z+a)<=n:
                extend.add((x,y+b,z+a,w))
        ach = extend
    return dict(cells=len(cells),mixed=sum(min(a,b)>0 for a,b in cells),
                mixed_sizes=sorted([a,b] for a,b in cells if a and b),
                matched_pairs=pairs,max_correct=n+p-pairs,
                max_correct_at_five_percent=max(x+y for x,y,_,_ in ach),
                simultaneous=any(5*x>=4*n and 5*y>=4*p for x,y,_,_ in ach))


def join(labels,manual):
    counts=Counter()
    for k in labels.keys() & manual.keys():
        r=manual[k]
        counts['common'] += 1
        counts['via_revert'] += r['From']=='changeset id mentioned in revert changeset'
        if r['Validated']=='Y':
            counts['reviewed']+=1
            counts['reviewed/'+str(labels[k])]+=1
            for tag in ('SPAM','Import','Tagging Error'):
                if r[tag]=='Y':
                    counts[tag+'/'+str(labels[k])]+=1
    counts.setdefault('reviewed',0)
    return counts


def audit(root):
    labels=read_labels(load(root,'ovid_labels.tsv'))
    sample=read_labels(load(root,'labels.tsv'))
    feature=unique(load(root,'changeset_features.tsv'))
    manual=unique(load(root,'changesets.csv'))
    require(all(labels[k]==v for k,v in sample.items()))
    groups=defaultdict(list)
    users=defaultdict(set)
    versions=set()
    for r in load(root,'edits.tsv'):
        key=r['changeset']
        ident=r['type'],r['id'],r['version']
        require(ident not in versions)
        versions.add(ident)
        users[key].add(r['uid'])
        groups[key].append((stamp(r['timestamp']),r['type'],r['operation']))
    require(groups.keys()==feature.keys()==sample.keys() and all(len(v)==1 for v in users.values()))
    observations=defaultdict(lambda:defaultdict(lambda:[0,0]))
    stats=defaultdict(Counter)
    for key,rows in groups.items():
        truth=sample[key]
        require(int(feature[key]['num_changes'])==len(rows))
        for mode,signature in signatures(rows):
            observations[mode][signature][truth]+=1
        end=stamp(feature[key]['closed_at'])
        seq=sorted(t for t,_,_ in rows)
        require(end>=seq[-1])
        for bucket in ('all', str(truth)):
            stats[bucket].update(tasks=1,events=len(rows),same_second=int(seq[0]==seq[-1]),
                                 ends_at_last=int(seq[-1]==end),
                                 gap_hour=int((end-seq[-1]).total_seconds()>=3600),
                                 events_before_last=sum(t<seq[-1] for t in seq),
                                 first_at_close=int(seq[0]==end))
    return dict(pins=PINS, labels=len(labels),positive=sum(labels.values()), manual=len(manual),
                validated=sum(r['Validated']=='Y' for r in manual.values()),
                shared=join(labels,manual),shared_sample=join(sample,manual),
                subjects=len(set.union(*users.values())), coverage=stats,
                bounds={k:ceiling(list(v.values())) for k,v in observations.items()},
                independently_timed_phases=False)


if __name__=='__main__':
    text=json.dumps(audit(Path(sys.argv[1])),sort_keys=True,indent=2)+'\n'
    filename=Path(__file__).with_suffix('.json')
    if sys.argv[2:]==['--write']:
        with filename.open('x',encoding='utf-8',newline='\n') as f:
            f.write(text)
    else:
        require(len(sys.argv)==2 and text==filename.read_text('utf-8'))
    print('matched',hashlib.sha256(text.encode()).hexdigest())
