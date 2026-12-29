"""Audit only prior sealed decisions, including paired observations with no time slack."""
from pathlib import Path
from collections import Counter
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture334c as c
from score334 import metadata
from capture334 import cap, check, digest


def audit(root,old,directory):
    sealed = directory/'forecasts334c.json'
    seal = json.loads((HERE/'seal334c.json').read_bytes())
    check(digest(sealed)==seal['forecasts'] and seal['code']==c.pins(directory,old))
    forecast = json.loads(sealed.read_bytes())
    scores = json.loads((HERE/'scores334c.json').read_bytes())
    pairs = []
    stats = Counter()
    seen = 0
    for i,(ref,edges,_,views) in enumerate(metadata(root)):
        answers = cap.unpack(forecast[str(i)]['base']['physical/none'])
        for mask,t,o in zip(answers,views['primary'],views['ordered'],strict=True):
            tag = 'same' if t==o else 'different'
            stats[tag]+=1
            stats[tag+'_excluded_time']+=int(not mask&(1<<t))
            stats[tag+'_excluded_order']+=int(not mask&(1<<o))
        for q,x,y,_ in edges:
            if q!=3:
                continue
            check(ref[x][8][:3]==ref[y][8][:3] and ref[x][2]=='legit' and ref[y][2]=='agent')
            check(all(col[x]==0 and col[y]==3 for col in views.values()))
            pairs.append(dict(record=i,correct=answers[x]==1 and answers[y]==8,
                              positive_window=sum(ref[j][0]<ref[j][1] for j in (x,y)),
                              receipt_ties=sum(ref[j][0]==ref[j][9] for j in (x,y))))
        seen+=1
    check(seen==12 and len(pairs)==3)
    for name in ('primary','ordered'):
        report = scores['counts']['base/'+name+'/physical/all']
        check(sum(x['correct'] for x in pairs)==report['pairs']['both'])
        suffix = '_excluded_time' if name=='primary' else '_excluded_order'
        check(stats['same'+suffix]+stats['different'+suffix]==report['total']['excluded'])
    # Independent reference tabulation only for non-empty six-phase records.
    older = {}
    for path in c.ZIPS:
        name = Path(path).stem
        snapshots = forecast[name]
        f = Counter()
        for i,r in enumerate(json.loads(zlib.decompress((old/path).read_bytes()))):
            labels = [v[6] for v in r['rows']]
            if len(set(labels))!=6:
                continue
            f['records']+=1
            test = r['split'] in {'test','held_out_test'}
            f['test']+=int(test)
            for k,packet in snapshots[str(i)].items():
                masks = cap.unpack(packet)
                if all(sum(m==1<<y for m in masks_y)>=(4*len(masks_y)+4)//5
                       and sum(not m&(1<<y) for m in masks_y)<=len(masks_y)//20
                       for y in range(6)
                       for masks_y in [[m for m,l in zip(masks,labels,strict=True) if l==y]]):
                    f[k]+=1
                    f[k+'/test']+=int(test)
        for key in snapshots['0']:
            tab = scores['older'][name+'/'+key]
            check([f['records'],f['test'],f[key],f[key+'/test']]==
                  [tab[x] for x in ('full','test','full_passed','test_passed')])
        older[name]=f
    return dict(pairs=pairs,labels=stats,older=older)


if __name__=='__main__':
    root,old,directory = map(Path,sys.argv[1:4])
    result = audit(root,old,directory)
    path = HERE/'audit334c.json'
    if '--write' in sys.argv:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    check(json.loads(path.read_bytes())==result)
    print(result['labels'],result['pairs'])
