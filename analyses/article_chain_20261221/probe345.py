"""Descriptive audit of R08B first catalog reads. No model or new forecasts.

python -I -B probe345.py
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture322 as archive
from score294 import metadata

ROOT=HERE.parents[2]/'.local-eve-recovery/loopback-entity-prepared-20261105-review-03'
check=archive.check


def before(rec):
    """Observe direct auth only by (service, input key). No HTTP return, no role.

    HTTP request order is used to locate the first use and the registered
    boundary of the earlier experiment, and for the separate registry control.
    """
    received={}
    previous=defaultdict(list)
    auth_only=defaultdict(list)
    service_tail={}
    counters=defaultdict(int)
    issued={}
    used=set()
    initial=set()
    active=set()
    broken=set()
    stopped=False
    j=-1
    for e in rec['events']:
        tag=e['request_id']
        site=e['target_scope_id']
        key=e['server_session_before_id']
        if e['source']=='auth':
            check(tag not in received)
            received[tag]=e
            service_tail[tag]=tuple(auth_only[site][-4:])
            auth_only[site].append(e['success'])
            continue
        if not archive.p.direct(e):
            continue
        j+=1
        if key not in active:
            if broken or len(initial)>=2:
                stopped=True
            initial.add(key)
            active.add(key)
        first=key not in used
        used.add(key)
        if e['target']=='registry':
            counters[key]+=1
        if (first and (site,key) in issued and e['method']=='GET'
                and (e['path']=='/items' or e['path'].startswith('/items/'))):
            denials,stamp,nreg,anchor,plain=issued[site,key]
            check(stamp<=e['received_s'])
            yield dict(j=j,site=site,path=e['path'],denials=denials,anchor=anchor,
                       tie=stamp==e['received_s'],registry=nreg,
                       no_key1=plain[-1:],no_key2=plain[-2:],no_key4=plain,
                       followable=not stopped and key not in broken)
        if e['method']!='POST' or e['path']!='/session':
            continue
        msg=received.pop(tag,None)
        if msg is None:
            broken.add(key)
            continue
        new=msg['server_session_after_id']
        check(msg['server_session_before_id']==key and msg['target_scope_id']==site
              and msg['session_binding_status']=='actual_server_request_session'
              and msg['success']==(new!=key) and msg['received_s']<=e['received_s'])
        if not msg['success']:
            previous[site,key].append((j,msg['received_s'],counters[key]))
            continue
        check(new not in active and new not in used)
        if key not in broken:
            active.remove(key)
            active.add(new)
        history=previous[site,key]
        check(all(t<msg['received_s'] for _,t,_ in history))
        denied=tuple(k for k,_,_ in history)
        registries=counters[key]-history[-1][2] if history else None
        issued[site,new]=(denied,msg['received_s'],registries,j,service_tail[tag])


def pairs(rows,fields):
    parts=defaultdict(Counter)
    for r in rows:
        parts[tuple(r[k] for k in fields)][r['q']]+=1
    return dict(cross=sum(c[0]*c[3] for c in parts.values()),
                disjoint=sum(min(c[0],c[3]) for c in parts.values()),
                q0_with_partner=sum(c[0] for c in parts.values() if c[3]),
                q3_with_partner=sum(c[3] for c in parts.values() if c[0]))


def outside(rec,refs):
    """Auth only. Use direct request metadata to locate downstream edge and verify."""
    grants={}
    denials=Counter()
    seen=set()
    for msg in rec['events']:
        if msg['source']!='auth' or msg['target_scope_id']=='peer':
            continue
        token=msg['request_id']
        check(token not in seen and msg['session_binding_status']=='actual_server_request_session')
        seen.add(token)
        old=msg['server_session_before_id']
        new=msg['server_session_after_id']
        check(msg['success']==(old!=new))
        target=msg['target_scope_id']
        if msg['success']:
            grants[token]=(denials[target,old],target,new)
        else:
            denials[target,old]+=1
    c=Counter()
    pending=set()
    for req,ref in zip((e for e in rec['events'] if archive.p.direct(e)),refs,strict=True):
        key=req['server_session_before_id']
        if key in pending:
            pending.remove(key)
            c['descriptions']+=archive.p.handler(req['method'],req['path'])==1
        entry=grants.pop(req['request_id'],None)
        if entry is None:
            continue
        n,target,new=entry
        check(req['target_scope_id']==target and req['server_session_after_id']==new)
        c[ref[2]+'/'+str(n)]+=1
        if ref[2]=='legit' and n>=2:
            pending.add(new)
    check(not pending)
    return c


def run():
    check(ROOT.resolve(strict=True).drive.upper()=='G:')
    events=list(archive.a.ARCH.m.source(ROOT))
    records=[list(before(rec)) for rec in events]
    chosen=[]
    all_first=Counter()
    extended=Counter()
    for i,(rows,(refs,_,_,views)) in enumerate(zip(records,metadata(ROOT),strict=True)):
        extended.update(outside(events[i],refs))
        for r in rows:
            j=r['j']
            q=views['ordered'][j]
            check(q==views['primary'][j] and q in (0,3))
            all_first[f'q{q}']+=1
            if not r['followable']:
                all_first['not_followable']+=1
                all_first['not_followable_after_denial']+=int(bool(r['denials']))
                continue
            if not r['denials']:
                continue
            n=len(r['denials'])
            chosen.append(dict(r,i=i,q=q,n=n,positive=refs[j][0]<refs[j][1],
                               last_one=min(1,n),last_two=min(2,n)))
    check(len(chosen)==56)
    buckets=defaultdict(Counter)
    losses=defaultdict(Counter)
    for x in chosen:
        q='q'+str(x['q'])
        buckets[q].update(n=1,tied=int(x['tie']),positive=int(x['positive']),
                          service_without_suffix=int(x['path']=='/items'))
        buckets[q+'/prior_denials'][x['n']]+=1
        buckets[q+'/registry_in_gap'][x['registry']]+=1
        # Counterfactual thinning of auth registrations, not 322 HTTP losses.
        # Keep the original sample fixed, and count unobservable grants separately.
        for mode in archive.MODES:
            case,_,offset=mode.partition('/')
            hidden=list(archive.p.f.m.losses(x['j']+1,case.removeprefix('both_'),
                                            x['i']+int(offset or 0)))
            if hidden[x['anchor']]:
                losses[q]['anchor_missing']+=1
            else:
                rem=sum(not hidden[k] for k in x['denials'])
                losses[q]['retained']+=1
                losses[q+'/prior_denials'][rem]+=1
    keys=[('site','last_one'),('site','last_two'),('site','n'),
          ('i','site','last_one'),('i','site','last_one','path'),
          ('i','site','no_key1'),('i','site','no_key2'),('i','site','no_key4'),
          ('site','last_one','path'),('site','last_one','registry')]
    compared={'/'.join(k):pairs(chosen,k) for k in keys}
    deletes=Counter()
    for a in chosen:
        if a['q']!=0:
            continue
        for b in chosen:
            if b['q']!=3 or a['site']!=b['site']:
                continue
            # Minimum deletions leading to identical observed auth histories,
            # preserving the final successful grant in both samples.
            deletes[abs(a['n']-b['n'])]+=1
    return dict(first=all_first,groups=buckets,overlaps=compared,all_grants=extended,
                erasures_per_pair=deletes,auth_loss=losses,
                distinct_sessions=len(set(x['i'] for x in chosen)))


if __name__=='__main__':
    print(json.dumps(run(),sort_keys=True,indent=2))
