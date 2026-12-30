"""Passive ATLAS retry attribution, RAM-only, identifiers never printed.

No inference of attack, maliciousness, purpose or causal independence.
Uses a disjoint rule cohort from the published anonymized archive (Zenodo
4320937). Replies are committed before joining the previous_attempt_id field.
"""
from collections import Counter, defaultdict
from datetime import datetime
import bz2
from hashlib import sha256
import json
from pathlib import Path
import sys
from time import sleep
from urllib.request import urlopen, Request

HERE = Path(__file__).absolute().parent
sys.path.insert(0,str(HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'))
from workflow_phase_review.task_injections import allowed

SOURCE = ('https://zenodo.org/api/records/4320937/files/'
          'transfers-20190606-20190731-anonymized.csv.bz2/content')
SIZE = 1 << 20
DEV = '39115b1332a31426301ecc855ce3a58973e6e68c19952e2e4853b94a4d11e109'
METHODS = ('clock','clock_unique','size','size_unique','open')
sha = lambda b:sha256(b).hexdigest()


def encode(v):
    return json.dumps(v,sort_keys=True,separators=(',',':'))


def data(test):
    size = (8 if test else 32)*SIZE
    with urlopen(Request(SOURCE,headers={'Range':f'bytes=0-{size-1}'}),timeout=90) as r:
        if r.status!=206 or not r.headers['Content-Range'].startswith(f'bytes 0-{size-1}/'):
            raise ValueError('bad range')
        raw = r.read(size)
    assert len(raw)==size and sha(raw[:8*SIZE])==DEV
    split = (2 if test else 16)*SIZE
    d = bz2.BZ2Decompressor()
    a = d.decompress(raw[:split])
    head,tail = a.rsplit(b'\n',1)
    first,rest = head.split(b'\n',1)
    assert first.startswith(b'account,state,activity,SIZE,src_rse,dst_rse,id,previous_attempt_id,retry_count,rule_id,')
    old = set()
    for line in rest.splitlines():
        p = line.split(b',')
        assert len(p)==21
        old.add(p[9])
    del a,head,rest
    chunk = (tail + d.decompress(raw[split:])).rsplit(b'\n',1)[0]
    meta = dict(compressed_bytes=size,prefix_sha256=sha(raw),first_sha256=sha(raw[:split]),
                developed_rules=len(old),slice_sha256=sha(chunk))
    del raw
    visible,truth = [],{}
    counts = Counter()
    seen = set()
    for line in chunk.splitlines():
        p = line.split(b',')
        assert len(p)==21
        counts['slice'] += 1
        if p[9] in old:
            counts['seen_rule'] += 1
            continue
        key = p[6]
        assert key and key not in seen and p[9] and p[5]
        seen.add(key)
        attempt = int(p[8])
        assert attempt>=0
        # Times are UTC-like integer labels. Only compare within the archive.
        def sec(x):
            return int((datetime.fromisoformat(x.decode())-datetime(1970,1,1)).total_seconds())
        creation = sec(p[16])
        # F is available only in the customer's history after its end.
        end = sec(p[19]) if p[1]==b'F' else None
        visible.append((key,p[9],p[5],attempt,int(p[3]),creation,end))
        if attempt>0:
            truth[key] = (p[7],p[1])
    counts.update(kept=len(seen),retries=len(truth),kept_rules=len({v[1] for v in visible}))
    return visible,truth,dict(meta,counts=counts)


def choose(rows):
    if not rows or len(rows)>128 or any(not r for r in rows):
        return None
    cover = allowed(rows)
    return cover[-1] if cover is not None else None


def predict(visible):
    parents,children = defaultdict(list),defaultdict(list)
    for key,rule,dst,retry,size,created,end in visible:
        if end is not None:
            parents[rule,dst,retry+1].append((key,size,end))
        if retry:
            children[rule,dst,retry].append((key,size,created))
    for group in sorted(children):
        for lag in (0,60):
            prefix,rows = [],[]
            same = []
            last = None
            for key,size,t in sorted(children[group],key=lambda v:(v[2],v[0])):
                if t!=last:
                    for done,old,oldsize in same:
                        rows.append(old)
                        prefix.append(oldsize)
                    same=[]
                    last=t
                current = frozenset(a for a,n,b in parents[group] if b+lag<t)
                exact = frozenset(a for a,n,b in parents[group] if n==size and b+lag<t)
                joint = choose(rows+[current])
                sized = choose(prefix+[exact])
                # Open world: a missing pre-window parent must remain possible.
                choices = current,joint,exact,sized,None
                pred = tuple(next(iter(x)) if x and len(x)==1 else None for x in choices)
                yield (key,lag,pred,len(rows)+1,joint is not None,sized is not None,
                       len(current),len(exact))
                same.append((key,current,exact))


def audit(calls,truth,visible):
    by_key = {v[0]:v for v in visible}
    totals,stats = defaultdict(Counter),defaultdict(Counter)
    groups = defaultdict(set)
    changes = defaultdict(Counter)
    for key,lag,pred,n,joint,sized,local,exact in calls:
        parent,state = truth[key]
        orig = by_key.get(parent)
        _,rule,dst,retry,size,at,_ = by_key[key]
        valid = orig is not None
        prefix = str(lag)
        s = stats[prefix]
        if lag==0:
            groups['groups'].add((rule,dst,retry))
            if n>=3:
                groups['three_or_more'].add((rule,dst,retry))
            if valid:
                groups['known'].add((rule,dst,retry))
                if n>=3:
                    groups['known_three'].add((rule,dst,retry))
        s.update(n=1,missing=int(not valid),no_id=int(not parent),three_plus=int(n>=3),
                 no_coverage=int(not joint),size_no_coverage=int(not sized),no_local=int(not local),
                 no_size=int(not exact),over_limit=int(n>128))
        if valid:
            _,r,d,a,k,_,end = orig
            s.update(known=1,known_three=int(n>=3),same_group=int((r,d,a+1)==(rule,dst,retry)),
                     same_size=int(k==size),previous_failed=int(end is not None),
                     strictly_earlier=int(end is not None and end+lag<at),
                     retry_success=int(state==b'D'))
        split = ['all','known' if valid else 'absent']
        if n>=3 and valid:
            split.append('known_three')
        for label in split:
            for name,guess in zip(METHODS,pred,strict=True):
                totals[f'{lag}/{label}/{name}'].update(n=1,correct=int(guess is not None and guess==parent),
                    wrong=int(guess is not None and guess!=parent),unknown=int(guess is None))
        for i,label in ((0,'clock'),(2,'size')):
            changes[f'{lag}/{label}'].update(gain=int(pred[i] is None and pred[i+1] is not None
                    and pred[i+1]==parent),harm=int(pred[i] is None and pred[i+1] is not None
                    and pred[i+1]!=parent),lost=int(pred[i] is not None and pred[i]==parent and pred[i+1] is None))
    assert len(calls)==2*len(truth)
    return dict(counts=stats,results=totals,changes=changes,groups={k:len(v) for k,v in groups.items()})


def digest(calls):
    return sha(encode([(k.hex(),d,[v.hex() if v else None for v in p],*rest)
                       for k,d,p,*rest in calls]).encode())


def main():
    assert __debug__ and len(sys.argv)==2
    mode = sys.argv[1]
    seal = HERE/'SEAL359R.md'
    if mode=='--new':
        assert not seal.exists()
    else:
        assert mode in ('--smoke','--verify')
    visible,truth,meta = data(mode=='--smoke')
    calls = list(predict(visible))
    stamp = dict(n=len(calls),forecasts_sha256=digest(calls),**meta)
    if mode=='--new':
        print(encode(stamp),flush=True)
        for _ in range(1200):
            if seal.is_file() and stamp['forecasts_sha256'] in seal.read_text('utf8'):
                break
            sleep(1)
        else:
            raise TimeoutError('no commitment')
        assert digest(calls)==stamp['forecasts_sha256']
    out = dict(pins=stamp,**audit(calls,truth,visible))
    if mode=='--smoke':
        print(out['counts']['0'])
    elif mode=='--verify':
        assert out==json.loads((HERE/'rucio359.json').read_text('utf8'))
        print('Reproduced.')
    else:
        print(encode(out),flush=True)


if __name__=='__main__':
    main()
