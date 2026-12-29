"""Count only once per key for the affected range. Score both R08B references."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture335d import KEYS, cap, check, digest, pins, load
from score334 import metadata
from score335 import measure, passed


def score(root,old,directory):
    seal = json.loads((HERE/'seal335d.json').read_bytes())
    f = directory/'forecasts335d.json'
    check(seal['forecasts']==digest(f) and seal['code']==pins(directory,old))
    cap.audit.provenance(root)
    data = json.loads(f.read_bytes())
    result = defaultdict(Counter)
    for i,(ref,edges,_,views) in enumerate(metadata(root)):
        if i not in cap.FULL:
            continue
        rows = data.pop(str(i))
        frames,cases = load(root,i)
        check(len(frames)==len(ref) and len(rows)==len(cases)+1)
        used = set()
        for j in [-1,*cases]:
            methods = rows[str(j)]
            idx = set(range(len(ref)))
            if j>=0:
                target = frames[j][2][0].after
                idx = {p for p,t in enumerate(frames) if t[0][1].before==target}
                check(not idx.intersection(used) and all(t>j and ref[t][2]==ref[j][2] for t in idx))
                used.update(idx)
            for k in KEYS:
                pred,post,events = methods[k]
                before,after = cap.unpack(pred),cap.unpack(post)
                check(len(ref)==len(before)==len(after))
                for view,labels in views.items():
                    tables = [defaultdict(Counter) for _ in range(2)]
                    diff = Counter(records=1,calls=len(idx),empty=int(not idx),
                                   recoveries=len(events),resumed=int(bool(idx.intersection(events))))
                    for t,(a,b,q) in enumerate(zip(before,after,labels,strict=True)):
                        measure(tables[0],q,a)
                        measure(tables[1],q,b)
                        if t not in idx:
                            if a!=b:
                                diff['outside']+=1
                                diff['other_lane']+=int(ref[t][2]!=ref[j][2])
                            continue
                        bit = 1<<q
                        diff.update(prior=int(a==bit),correct=int(b==bit),gained=int(a!=bit and b==bit),
                                    lost=int(a==bit and b!=bit),all_before=int(a==63),all_after=int(b==63),
                                    prior_ex=int(not a&bit),excluded=int(not b&bit),
                                    new_ex=int(bool(a&bit) and not b&bit),changed=int(a!=b))
                    diff.update(passed_before=int(passed(tables[0])),passed_after=int(passed(tables[1])))
                    for group in (['full'] if j<0 else ['drop',ref[j][2],f'record{i}']):
                        result[f'{group}/{view}/{k}'].update(diff)
    check(not data)
    return result


if __name__=='__main__':
    root,old,directory = map(Path,sys.argv[1:4])
    result = score(root,old,directory)
    target = HERE/'results335d.json'
    if sys.argv[4:]==['--write']:
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    check(json.loads(target.read_bytes())==result)
    print('335d verified')
