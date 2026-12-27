"""Independent recount of the ordered traces. No classifier, SQL or grader imports."""
import base64
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import zlib

HERE = Path(__file__).resolve().parent
PINS = {
    'records248.zb64':'3e7eafc23dd41edc85b55e7d978347c75051c414d949f3c98a43c4824ed04acf',
    'owner248.zb64':'7f5f5a92163a087f585528f609f42a656b5b879a1f4590dac1264dff9f033488',
    'records248b.zb64':'bf07f2b23fb1b972a563c016499bca0c13ae1203b8720aeb489c71390d0813ce',
}
OUT = HERE/'order248.json'


def require(condition):
    if not condition:
        raise ValueError('bad comparison record')


def load(name):
    raw = (HERE/name).read_bytes()
    require(sha256(raw).hexdigest()==PINS[name])
    return json.loads(zlib.decompress(base64.b64decode(raw.strip(),validate=True)))


def categorize(row,owner):
    sums,expression,grant = row['contract']
    require(owner[0]==sums[0]==expression[0]==grant[0] and owner[2]==grant[4])
    a,b = sums[4]
    i,j = a.index(8),b.index(8)
    require(a[j]==5 and b[i]==5 and a.count(4)==3 and b.count(4)==3)
    weights = expression[4]
    require(weights in ([4,-1,-12],[-1,4,-12]))
    selected = (i,j)[weights.index(4)]
    role = 0 if selected in owner[2] else 3 if selected<2 else 5
    return (i,j,tuple(owner[2]),row['history'],row['n']),selected,role


def audit():
    remote,truth,local = (load(k) for k in PINS)
    result = defaultdict(Counter)
    pairs = defaultdict(list)
    for idx,(r,t,g) in enumerate(zip(remote['rows'],truth['rows'],local['rows'],strict=True)):
        group,field,expected = categorize(r,t)
        require(g['index']==idx)
        tag = str(r['n'])
        expected_mask = 1<<expected
        clock = {}
        for mode in ('remote','direct','prepared'):
            arms = r if mode=='remote' else g['arms']
            a = arms['measured' if mode=='remote' else mode]
            base = arms['control']
            start,finish,use = a['start'],a['finish'],a['use']
            require(a['output']==base['output']==[185,555])
            limit = base['use']-base['start']
            before = a.get('pre',start)
            slot = result[mode+'/'+tag]
            slot.update(n=1)
            if mode=='remote':
                cut,value,issued,got = a['reply']
                if not a['applied']:
                    require(got>=finish)
                    slot['issued_after_use' if issued>=use else 'issued_but_late']+=1
                    clock[mode]=(False,False,False)
                    continue
                at,decision,end,_ = a['applied']
            else:
                cut,value,issued,got,at,decision,end = a['reply']
            order = (start,cut,issued,got,at,end,use,finish)
            keys = ('start','cut','receipt','arrival','check','use','finish')
            first = next((name for name,u,v in zip(keys,order,order[1:]) if u>=v),None)
            if first:
                slot['first_tie_'+first]+=1
            right = value[2]==1<<field and value[4]==expected_mask and value==decision
            ok = first is None and right and use<min(start+250000000,value[-1])
            fits = ok and end-before<limit
            fits_use = ok and use-before<limit
            slot.update(timely=int(ok),guard_fits=int(fits),use_fits=int(fits_use))
            if fits:
                slot['control_first' if base['start']<start else 'control_later']+=1
            clock[mode]=ok,fits,fits_use
        pairs[group].append((expected,clock))
    require(len(pairs)==480)
    for a,b in pairs.values():
        for mode in a[1]:
            for kind in ('all','same' if a[0]==b[0] else 'different'):
                slot = result[mode+'/pairs/'+kind]
                slot['n']+=1
                for l,key in enumerate(('timely','guard_fits','use_fits')):
                    slot[key]+=int(a[1][mode][l] and b[1][mode][l])
    return dict(result)


if __name__=='__main__':
    import sys
    require(sys.argv[1:] in ([],['--write']))
    raw = (json.dumps(audit(),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    require(OUT.read_bytes()==raw)
    print(sha256(raw).hexdigest())
