"""Post-hoc sensitivity analysis for the hidden unacknowledged POST in R08B.

Run with the project interpreter, -I -B. No writes or identifiers in the output.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import audit344 as a
from score294 import metadata

check=a.check
IDX=2
POS=417


def links(rec):
    """Reconstruct lanes from pre-call keys and earlier grants alone."""
    grants={}
    keys,used={},set()
    operations=[]
    counts=Counter()
    for event in rec['events']:
        tag=event['request_id']
        if event['source']=='auth':
            check(tag not in grants)
            grants[tag]=event
        if not a.archive.p.direct(event):
            continue
        old=event['server_session_before_id']
        if old not in keys:
            check(len(keys)<2 and old not in used)
            keys[old]=len(keys)
            used.add(old)
        lane=keys[old]
        j=len(operations)
        grant=grants.pop(tag,None)
        new=old
        if grant is not None:
            check(grant['target_scope_id']==event['target']
                  and grant['server_session_before_id']==old
                  and grant['session_binding_status']=='actual_server_request_session')
            new=grant['server_session_after_id']
            check((old!=new)==grant['success'])
            if new!=old:
                check(new not in used)
                keys[new]=keys.pop(old)
                used.add(new)
        if j==POS:
            check(grant is None and old==new and event['method']=='POST')
        operations.append((lane,old,new,tag,grant))
        if j>POS:
            counts.update(n=1,authorizations=int(grant is not None),
                          rotations=int(new!=old))
    return operations,counts


def verify_links(rec,trace,refs):
    """Labels, client returns and actual rotations are only used after replay."""
    clients={c['actual_response_binding']['request_id']:c for c in rec['clients']}
    rotations={c['request_id']:c for c in rec['public_session_rotations']}
    owner={}
    counts=Counter()
    prior={}
    for j,(obs,ref) in enumerate(zip(trace,refs,strict=True)):
        lane,old,new,tag,grant=obs
        c=clients[tag]
        b=c['actual_response_binding']
        check(b['prior_session_id']==old and b['server_session_id']==new)
        check(owner.setdefault(lane,ref[2])==c['actor']==ref[2])
        check((tag in rotations)==(old!=new))
        if old!=new:
            rot=rotations[tag]
            check(rot['after_session_id']==new and rot['before_session_id']==old
                  and rot['target_scope_id']==grant['target_scope_id'])
        if lane in prior:
            check(prior[lane][0]==old and prior[lane][1]<=ref[0])
        if j==POS:
            check(c['status']==409 and tag not in rotations)
        if j>POS:
            counts.update(n=1,legit=int(ref[2]=='legit'),
                          same_tick=int(prior[lane][1]==ref[0]),
                          available=int(ref[0]<ref[1]))
        prior[lane]=(new,ref[9])
    check(len(set(owner.values()))==2)
    return counts


def run():
    frozen=a.SOURCE.read_bytes()
    check(sha256(frozen).hexdigest()==a.PIN)
    packets=json.loads(zlib.decompress(frozen))['records'][IDX]
    archive=a.archive
    rec=list(archive.a.ARCH.m.source(a.ROOT))[IDX]
    train=[(int(i>=144),s) for i,s in enumerate(a.training.training())]
    check(len(train)==672 and sum(len(s) for _,s in train)==167974)
    infer=a.direct(train)
    lanes,links_count=links(rec)
    differences=[]
    modes=0
    sources=Counter()
    for col,name in enumerate(archive.MODES):
        events=archive.stream(rec,IDX,name)
        for j,event in enumerate(events):
            grants,ordinary,missing=next(events)
            if j==POS:
                break
        if not missing:
            continue
        check(event[1].method=='POST' and event[1].kind==0 and grants==()
              and ordinary is None)
        modes+=1
        strong=bytes.fromhex(packets[col])
        weak,_=a.requests(rec,IDX,name,infer)
        notified,_=a.requests(rec,IDX,name,infer,close_notice=True)
        changed={}
        for j,(triplet,control) in enumerate(zip(weak,notified,strict=True)):
            before=tuple(strong[4*j+1:4*j+4])
            check(before==control)
            if triplet!=before:
                check(j>POS and before==(63,63,63) and triplet[0]!=63)
                sources.update(clock_diff=int(triplet[1]!=triplet[0]),
                               key_diff=int(triplet[2]!=triplet[0]))
                changed[j]=triplet[0]
        differences.append(changed)
    positions=set(differences[0])
    check(modes==6 and len(positions)==91 and all(set(x)==positions for x in differences))
    # Freeze in-memory choices before consulting the two labelling conventions.
    known=json.loads((HERE/'audit344.json').read_bytes())['secondary_hidden_unconfirmed']
    check(sum(len(x) for x in differences)==known['different']==546)
    check(sum(m.bit_count()==1 for x in differences for m in x.values())==known['weak_singleton'])
    refs,_,_,views=list(metadata(a.ROOT))[IDX]
    check(len(refs)==len(lanes))
    check([j for j in positions if views['ordered'][j]!=views['primary'][j]]==[469])
    check(views['ordered'][469]==1 and views['primary'][469]==2)
    valid=verify_links(rec,lanes,refs)
    # Separate diagnostic only. This return channel is discarded by inputs()
    # in capture344, and was not provided to the alternative replay either.
    seq=archive.stream(rec,IDX,'clean')
    for j,event in enumerate(seq):
        authorization,ordinary,_=next(seq)
        if j==POS:
            request=event[1]
            at=event[0]
            check(authorization==() and ordinary is None)
        if j==POS+1:
            note,=[n for n in event[5] if n.token==request.token]
            check(note.before==note.after==request.before==event[1].before
                  and not note.ok and note.received<event[0])
            valid.update(next_after_ns=event[0]-at,ack_before_next_ns=event[0]-note.received)
            break
    check(lanes[422][1]!=lanes[422][2] and all(x[1]==x[2] for x in lanes[418:422]))
    results=defaultdict(Counter)
    for view,truth in views.items():
        for changes in differences:
            for j,mask in changes.items():
                bit=1<<truth[j]
                for key in ('all','q'+str(truth[j]),refs[j][2],
                            'before_rotation' if j<422 else 'from_rotation',
                            'stable' if views['ordered'][j]==views['primary'][j] else 'disputed'):
                    results[view+'/'+key].update(
                        n=1,exact=int(mask==bit),excluded=int(not mask&bit),
                        ambiguous=int(mask.bit_count()>1),unknown_with_truth=int(mask!=bit and bool(mask&bit)),
                        wrong_single=int(mask.bit_count()==1 and mask!=bit),
                        positive=int(refs[j][0]<refs[j][1]),
                        positive_right=int(refs[j][0]<refs[j][1] and bit==mask))
                if not mask&bit:
                    check(mask.bit_count()==1)
                    results[view+'/false_singleton']['q'+str(truth[j])+'-as-q'+str(mask.bit_length()-1)]+=1
        for j in positions:
            bit=1<<truth[j]
            masks=[x[j] for x in differences]
            results[view+'/distinct'].update(n=1,all_exact=int(all(m==bit for m in masks)),
                 any_exclusion=int(any(not m&bit for m in masks)),
                 any_ambiguous=int(any(m.bit_count()>1 for m in masks)))
    unchanged=Counter(refs[j][2] for j in range(POS+1,len(refs)) if j not in positions)
    check(sum(sources.values())==0)
    check(results['primary/all']['n']==results['ordered/all']['n']==546)
    return dict(modes=modes,links=links_count,client_check=valid,
                unaltered=unchanged,alternatives=sources,results=results)


if __name__=='__main__':
    print(json.dumps(run(),sort_keys=True,indent=2))
