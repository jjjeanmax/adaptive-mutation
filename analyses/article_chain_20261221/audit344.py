"""Recompute the selected marginal masks by filtering ordinary training rows.

Preselected before opening the seal: first held-out R06, prefixes of length
96 per lane, all outcome channels. R08B records 2 (missing grant) and 4 (full),
all positions, clean, both_single/0 and both_bursts/0. No new classifier imports.
Secondary checks after the first R06 proved to have an empty second lane:
first complete R06 and six R08B/2 masks with a hidden, unconfirmed opening.
"""
from collections import Counter, defaultdict
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sys
import zlib

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture342 as training
import capture322 as archive

PIN = '5b8ae3663fb02ca3a489a1ccdf628c81b766f3d67dc39bf63efd54f3c2d17442'
SOURCE = Path('G:/dissertation/Lab02/series344/forecast344.z')
ROOT = HERE.parents[2]/'.local-eve-recovery/loopback-entity-prepared-20261105-review-03'
OUT = HERE/'audit344.json'
OPS = 'GDCRXOHJ'
GET, POST = OPS[:5],OPS[5:]
START = ('^',None)
MODES = ('clean','both_single/0','both_bursts/0')


def check(ok):
    if not ok:
        raise ValueError('inconsistent passive audit')


def select(counts):
    pooled = counts.sum(axis=0)
    if pooled.sum()<12:
        return 63
    mass = 0
    for level in sorted(set(pooled.tolist()), reverse=True):
        mass += level * int((pooled==level).sum())
        if mass*20>=19*pooled.sum():
            break
    keep = pooled>=level
    for dist in counts:
        if dist.max()>0:
            keep |= dist==dist.max()
    return sum(2**i for i in range(6) if keep[i])


def direct(training_cases):
    n = sum(len(x) for _,x in training_cases)
    # Each row represents a single training position, newest observation first.
    # No bit sets, suffix keys, imputation or expansion of missing observations.
    X = np.full((32,n),-1,dtype=np.int8)
    op = np.empty(n,dtype=np.int8)
    labels = np.zeros(n,dtype=np.int8)
    i=0
    for source, trace in training_cases:
        history=[16]
        for action,status,q in trace:
            labels[i]=q+6*source
            op[i]=OPS.index(action)
            X[:len(history),i]=history
            history=[2*int(op[i])+int(status==200)]+history[:31]
            i+=1
    def candidates(symbols,success):
        if symbols=='^':
            return (16,)
        return tuple(2*OPS.index(c)+b for c in symbols
                     for b in ((0,1) if success is None else (success,)))
    rows={s:np.flatnonzero(np.isin(op,[OPS.index(c) for c in s]))
          for s in (*OPS,GET,POST)}

    @lru_cache(maxsize=16384)
    def infer(symbols, past):
        pos=rows[symbols]
        depth=0
        for column,token in zip(X,past):
            possible=candidates(*token)
            values=column[pos]
            allowed=values==possible[0]
            for value in possible[1:]:
                allowed |= values==value
            narrowed=pos[allowed]
            if len(narrowed)<12:
                break
            pos=narrowed
            depth+=1
        freqs=np.bincount(labels[pos],minlength=12).reshape(2,6)
        return select(freqs),depth
    return infer


def boundaries():
    cases=[([11],[0],63),([12],[0],1),([19,1],[0],1),([18,1,1],[0],7),
           ([19],[0,1],3),([38],[0,1,1],7),([0],[0,0,12],4)]
    for u,v,answer in cases:
        check(select(np.array([row+[0]*(6-len(row)) for row in [u,v]]))==answer)
    toy=direct([(0,[('G',200,0),('C',200,1)])]*12+
               [(1,[('C',200,3)])]*12)
    check(toy('C',(START,))==(8,1))
    check(toy('C',((GET,None),START))==(2,2))
    check(toy('C',(('G',False),))==(10,0))
    check(toy('J',())==(63,0))
    return len(cases)+4


def older(infer,full=False):
    idx=-1
    for split,name,group in training.m.history():
        if split=='train':
            continue
        idx+=1
        if name=='r06' and (not full or len({q for trace,_ in group for _,_,q in trace})==6):
            break
    check(name=='r06')
    outputs=[]
    for trace,_ in group:
        prefix=trace[:96]
        lanes=[]
        for mode in ('full','4/16','all'):
            prev=(START,)
            answers=[]
            for j,(op,status,_) in enumerate(prefix):
                answers.append(infer(op,prev))
                hidden=mode=='all' or (mode=='4/16' and j%16<4)
                prev=((op,None if hidden else status==200),)+prev[:31]
            lanes.append(answers)
        outputs.append(lanes)
    return idx,outputs


def requests(record,index,mode,infer,*,close_notice=False):
    head,_,offset=mode.partition('/')
    case=('clean','both_single','both_bursts').index(head)
    rng=Random(138000+100*case+index+int(offset or 0))
    lost=case==2 and rng.random()<.1
    cache={}
    previous={}
    active={}
    failed=set()
    fresh={}
    stopped=False
    last=-1
    counts=Counter()
    rows=[]
    for e in record['events']:
        tag=e['request_id']
        if e['source']=='auth':
            check(tag not in cache)
            cache[tag]=e
        if not archive.p.direct(e):
            continue
        if case==1:
            lost=rng.random()<.1
        absent=lost
        if case==2 and rng.random()<(.2 if lost else 1/45):
            lost=not lost
        at=round(e['received_s']*1e9)
        if at!=last:
            old=set(active)
            maybe=False
            last=at
        key=e['server_session_before_id']
        exposed=maybe and key not in old
        if absent:
            action=GET if e['method']=='GET' else POST
        else:
            path=e['path']
            action={1:'G' if path=='/' else 'D',2:'C',3:'O',
                    4:'H' if path=='/handoff' else 'J',5:'R',6:'X'}[
                        archive.p.handler(e['method'],path)]
        maybe |= action in ('O',POST)
        if key not in active:
            if len(previous)>=2 or failed:
                stopped=True
            elif not stopped:
                active[key]=len(previous)
                previous[active[key]]=[(-1,START,START)]
        lane=active.get(key)
        counts.update(n=1,missing=int(absent),exposed=int(exposed))
        if stopped or lane in failed:
            counts['unavailable']+=1
            rows.append((63,63,63))
            continue
        history=previous[lane]
        a=tuple(entry[1] for entry in history)
        b=tuple(either if when==at else entry for when,entry,either in history)
        full,depth=infer(action,a)
        hidden=infer(action,b)[0]
        rows.append((full,63 if exposed else hidden,
                     63 if exposed and fresh.get(lane)!=at else hidden))
        counts.update(same_time=int(history[0][0]==at),
                      depth32=int(depth==32),depth0=int(depth==0))
        # The current response becomes available only now.
        mapped=action
        grant=cache.pop(tag,None)
        if grant is not None:
            check(action in ('O',POST) and grant['server_session_before_id']==key
                  and grant['target_scope_id']==e['target']
                  and grant['session_binding_status']=='actual_server_request_session')
            mapped='O'
            success=grant['success']
            new=grant['server_session_after_id']
            check((new!=key)==success)
            counts['hidden_grant']+=int(absent)
            if success:
                check(new not in active)
                active[new]=active.pop(key)
                fresh[lane]=at
        elif action=='O' or (close_notice and absent and e['method']=='POST'
                             and archive.p.handler(e['method'],e['path'])==3):
            failed.add(lane)
            counts['grant_absent']+=1
            continue
        else:
            success=None if absent else e['status']==200
        previous[lane]=[(at,(mapped,success),(action,None))]+history[:31]
    return rows,counts


def audit():
    result=dict(pin=PIN,boundaries=boundaries(),r06={},r08={},secondary_full_r06={})
    train=[(int(i>=144),series) for i,series in enumerate(training.training())]
    check(len(train)==672 and sum(len(s) for _,s in train)==167974)
    infer=direct(train)
    originals=[(name,older(infer,flag)) for name,flag in [('r06',False),('secondary_full_r06',True)]]
    sources=list(archive.a.ARCH.m.source(ROOT))
    subset={(i,m):requests(sources[i],i,m,infer) for i in (2,4) for m in MODES}
    check(not set(sys.modules).intersection(('capture344','score344','phase_request_marginal')))
    # Original forecasts opened only after the alternative predictions.
    raw=SOURCE.read_bytes()
    check(sha256(raw).hexdigest()==PIN)
    frozen=json.loads(zlib.decompress(raw))
    for key,(idx,old) in originals:
        family,name,blocks=frozen['older'][idx]
        check(family=='old' and name=='r06')
        for n,mode in enumerate(('full','4/16','all')):
            c=Counter()
            for lane,packet in zip(old,blocks,strict=True):
                sealed=bytes.fromhex(packet)[1+2*n::6]
                for j,(y,depth) in enumerate(lane[n]):
                    c.update(n=1,mismatch=int(y!=sealed[j]),depth32=int(depth==32),
                             depth0=int(depth==0))
            result[key][mode]=c
    for (i,mode),(outputs,c) in subset.items():
        sealed=bytes.fromhex(frozen['records'][i][archive.MODES.index(mode)])
        check(len(sealed)==4*len(outputs))
        for h,label in enumerate(('compatible','clock','issued_key')):
            c[label+'_mismatch']=sum(v[h]!=x for v,x in zip(outputs,sealed[1+h::4],strict=True))
        result['r08'][str(i)+'/'+mode]=c
    # Counterfactual negative control. A hidden POST with no trusted grant
    # is indistinguishable from an ordinary hidden POST in the weak channel.
    # Compare both observer contracts without changing a published forecast.
    counts=Counter()
    for mode in archive.MODES:
        case,_,offset=mode.partition('/')
        if not list(archive.p.f.m.losses(418,case.removeprefix('both_'),2+int(offset or 0)))[-1]:
            continue
        rows,c=requests(sources[2],2,mode,infer)
        with_notice,_=requests(sources[2],2,mode,infer,close_notice=True)
        sealed=bytes.fromhex(frozen['records'][2][archive.MODES.index(mode)])
        counts['modes']+=1
        for j,row in enumerate(rows):
            s=tuple(sealed[4*j+1:4*j+4])
            counts.update(n=1,before_or_at=int(j<=417 and row!=s),different=int(row!=s),
                          notice_mismatch=int(with_notice[j]!=s),
                          weak_narrower=int(row[0]!=63 and s[0]==63),
                          weak_singleton=int(row[0].bit_count()==1 and s[0]==63),
                          sealed_narrower=int(row[0]==63 and s[0]!=63))
    result['secondary_hidden_unconfirmed']=counts
    check(all(v==0 for group in result.values() if type(group) is dict
              for c in group.values() if isinstance(c,Counter)
              for name,v in c.items() if name.endswith('mismatch')))
    check(counts['notice_mismatch']==0 and counts['before_or_at']==0)
    return result


if __name__=='__main__':
    result=audit()
    data=(json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    print(data.decode())
    check(sys.argv[1:] in ([],['--write']))
    if sys.argv[1:]:
        with OUT.open('xb') as fh:
            fh.write(data)
    check(OUT.read_bytes()==data)
