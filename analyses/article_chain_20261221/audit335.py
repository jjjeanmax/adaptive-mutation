"""Cross-check archived phase losses and what recovery changes relative to delivery."""
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture335d as d
from score334 import metadata
from capture335d import KEYS, cap, check, digest


def read(directory,part):
    f = directory/f'forecasts335{part}.json'
    check(digest(f)==json.loads((HERE/f'seal335{part}.json').read_bytes())['forecasts'])
    return json.loads(f.read_bytes())


def losses(old,directory):
    archive = read(directory,'')
    flips,fail = Counter(),[]
    for name,pin in d.b.z.c.ZIPS.items():
        check(d.b.z.c.build.sha256((old/name).read_bytes()).hexdigest()==pin)
        title = Path(name).stem
        for j,r in enumerate(json.loads(zlib.decompress((old/name).read_bytes()))):
            row = archive[title][str(j)]
            total,ok,bad = Counter(),Counter(),Counter()
            for src,v,w in zip(r['rows'],cap.unpack(row['link']),cap.unpack(row['guard']),strict=True):
                q = src[6]
                if v!=w:
                    flips[f'{src[5]} q{q} {v}-{w}']+=1
                total[q]+=1
                ok[q]+=int(w==1<<q)
                bad[q]+=int(not w&(1<<q))
            for q,n in total.items():
                if 5*ok[q]<4*n or 20*bad[q]>n:
                    fail.append([title,j,q,n,ok[q],bad[q]])
    return dict(flips=flips,failed=fail)


def check_changes(root,directory):
    masks = read(directory,'d')
    totals = {k:Counter() for k in KEYS}
    cap.audit.provenance(root)
    for i,(ref,_,_,views) in enumerate(metadata(root)):
        if i not in cap.FULL:
            continue
        stream,cases = d.load(root,i)
        rows = masks[str(i)]
        for j in cases:
            target = stream[j][2][0].after
            for key in KEYS:
                dst = totals[key]
                orig = cap.unpack(rows['-1'][key][0])
                a,b,steps = rows[str(j)][key]
                x,y = cap.unpack(a),cap.unpack(b)
                for t,(v,w,full) in enumerate(zip(x,y,orig,strict=True)):
                    if v==w:
                        continue
                    check(v==63 and w==full and stream[t][0][1].before==target and steps[0]<=t)
                    dst['changed']+=1
                    primary,order = views['primary'][t],views['ordered'][t]
                    if not w&(1<<primary):
                        dst['excluded_by_time']+=1
                        if w==1<<order:
                            check(ref[t][5] and primary!=order)
                            dst['exact_old_at_tied_transition']+=1
                        elif not w&(1<<order):
                            dst['both_wrong']+=1
                    if w==1<<primary:
                        dst['correct_by_time']+=1
                        dst['positive_window']+=int(ref[t][0]<ref[t][1])
    return totals


if __name__=='__main__':
    root,old,directory = map(Path,sys.argv[1:4])
    result = dict(legacy=losses(old,directory),r08b=check_changes(root,directory))
    target = HERE/'audit335.json'
    if sys.argv[4:]==['--write']:
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    check(json.loads(target.read_bytes())==result)
    print(result)
