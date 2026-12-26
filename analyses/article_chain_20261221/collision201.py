"""What is lost if a supported ordinary pattern prevents a unique q1?"""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score201 as local
import score200b as b
from score200c import SEAL,unpack
from score200b import check,c,HERE,digest,archives,firsts,reference,save
from predict200b import observations
from phase_request_prior_prefix import votes
from stream200 import restore, pins


def keys_from_ordinary():
    # Keep one observed key per form. No archival task label is used here.
    check(digest(HERE/'live201.json')==local.SEAL)
    doc = c.read('live201')
    check(doc['pins']==local.m.pins())
    known = set()
    for seq in doc['records']:
        if seq[0][0][2]!=seq[-1][0][2]:
            continue
        rows = [(entry[3][0][0],(w[3],w[0],(w[4],w[5]),'GET'),(w[0],200))
                for entry in seq for w in (entry[0],)]
        _,x = list(observations(rows))[-1]
        check(x.key(True))
        known.add(x.key(True))
    check(len(known)==2)
    return known


def audit(folder,root):
    check(digest(HERE/'stream200.json')==SEAL and digest(HERE/'sealed200b.json')==b.SEAL)
    known = keys_from_ordinary()
    tables = restore()
    doc = c.read('stream200')
    check(doc['pins']==pins())
    comparisons = c.read('sealed200b')['records']
    counts = defaultdict(Counter)
    for part in b.b.PARTS:
        for i,rec in enumerate(archives.series(folder,root,part)):
            if part=='r08b':
                raw = archives.m.incoming(rec)
                refs = reference(rec)
                labels = [r[3] for r in refs]
                first = firsts(rec,refs)
            else:
                raw,labels,_ = archives.frozen.c.model.w.p.assigned(rec)
                check(raw==archives.historical_inputs(rec))
            keys = {j for j,x in observations(raw) if x.key(True) in known
                    and votes(tables,x).agreed==2}
            selected = {j for j,w,v,u,*_ in comparisons.pop(f'{part}/{i}') if w!=u}
            check(keys<=selected)
            counts[part].update(proposals=len(selected),same=len(keys),
                                ordinary=sum(labels[j]==0 for j in keys),
                                q1=sum(labels[j]==1 for j in keys))
            if part!='r08b':
                continue
            for mode in ('single','bursts'):
                a,z = (unpack({'masks':v},len(raw))
                       for v in doc['records'][f'{mode}/{i}/true']['columns'])
                for j,q in enumerate(labels):
                    if q!=1:
                        continue
                    for k in ('all','first') if j in first else ('all',):
                        counts[mode+'/'+k].update(n=1,correct=int(z[j]==2),
                            overlap=int(j in keys),original=int(a[j]==2 and j in keys),
                            increment=int(a[j]!=2 and z[j]==2 and j in keys),
                            protected=int(z[j]==2 and j not in keys))
    check(not comparisons)
    return dict(observed_types=len(known),counts=counts,external_labels=None)


if __name__ == '__main__':
    save('collision201',audit(*map(Path,sys.argv[1:3])),sys.argv[3:])
