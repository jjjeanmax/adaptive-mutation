"""Passive prefix replay, followed by retrospective controls with changed assumptions."""
from collections import Counter, defaultdict
from itertools import permutations, product
from pathlib import Path
import json
import sys
import verify_reuse_outcomes as v
from prepare135 import check, save, digest, HERE, LAB, read, pack
from workflow_phase_review.task_reuse import observe
from phase_request_scope import NAMES, Scope

MS = 1_000_000


def rows(mode,name,index):
    file=name+'.jsonl'
    raw=(v.ROOT/mode/file).read_bytes()
    check(v.sha256(raw).hexdigest()==index[mode][file])
    return [json.loads(line) for line in raw.splitlines()]


def keys(x):
    return tuple(x[k] for k in ('session','task','version','operation'))


def calls(mode,index):
    seen=defaultdict(list)
    reads={}
    last=0
    for event in rows(mode,'calls',index):
        row={k:event[k] for k in ('peer','reply','arrived_ns','sent_ns')}
        check(last<=row['sent_ns']<=row['arrived_ns'])
        last=row['arrived_ns']
        body=row['reply']
        if row['peer']=='reader' and body.get('op')=='close':
            continue
        key=keys(body)
        seen[key].append(row)
        if row['peer']=='reader' and body['op']=='deliver':
            k=(key,body['parts'])
            check(k not in reads)
            reads[k]=row['sent_ns'],last
    check(len(seen)==324 and len(reads)==972)
    return seen,reads


def capture(mode,index):
    seen,reads=calls(mode,index)
    session={}
    records={}
    prev=0
    for row in rows(mode,'predictions',index):
        if row['part']!=2:
            continue
        key=keys(row)
        sid,task,version,_=key
        tick=row['tick_ns']
        check(prev<tick<=row['issued_ns']<=row['received_ns'])
        prev=row['received_ns']
        # Strictly visible prefixes only. No raw consumer requests or assignments.
        frames=[x for x in seen[key] if x['arrived_ns']<tick and
                x['reply'].get('op')!='begin']
        out=observe({k:row[k] for k in v.IDENTITY},2,frames,tick,5000*MS)
        check(out['valid'] and out==row['estimate']['observed'])
        change={'none':0,'id':3,'value':5}[out['deviation']]
        check(out['conditional']=='q'+str(change))
        actor,lookup=session.setdefault(sid,(Scope(),{}))
        slot=lookup.setdefault(task,len(lookup))
        mask=actor.update(slot,version,change,frames[-1]['arrived_ns'],tick)
        check(actor.valid and key[:3] not in records)
        recent=None
        if version==2:
            earlier=records[(sid,task,1)][0]
            instants=[reads[earlier,p][1] for p in (1,2,3)]
            check(instants[-1]<tick)
            recent=all(0<y-x<25*MS for x,y in zip(instants,instants[1:]))
        records[key[:3]]=key,slot,change,mask,recent,prev-row['start_ns'],prev
    check(len(session)==81 and len(records)==324)
    # End times from future messages are consulted only to score original force.
    check(all(0<=duration<250*MS and received<reads[key,3][0]
              for key,_,_,_,_,duration,received in records.values()))
    return records


def tally(cells,key,mask,q):
    check(type(mask) is int and 0<mask<=63)
    z='wrong' if not mask & (1<<q) else 'ok' if mask.bit_count()==1 else 'unknown'
    cells[key][z]+=1
    cells[key]['n']+=1


def join(mode,records,index):
    counts=defaultdict(Counter)
    cache={}
    for job in rows(mode,'truth',index):
        sid=job['session']
        roles=tuple(job['bits'])
        check(roles not in cache)
        sample=[]
        for i,q in enumerate(roles):
            k=(sid,job['tasks'][i%2],1+i//2)
            _,slot,change,mask,recent,_,_=records[k]
            check(slot==i%2)
            sample.append(change)
            for name,m in zip(NAMES,mask,strict=True):
                tally(counts,name+'/'+str(q),m,q)
                if i>=2 and roles[i-2]!=q:
                    tally(counts,name+'/transition',m,q)
            if i>=2:
                counts['previous_triple/'+str(q)]['n']+=1
                counts['previous_triple/'+str(q)]['present']+=int(recent)
                tally(counts,'previous_role',1<<roles[i-2],q)
        cache[roles]=sample
    check(set(cache)==set(product(v.ROLES,repeat=4)))
    return counts,cache


def mix(first,second):
    counts=defaultdict(Counter)
    for roles,changes in first.items():
        seen=Scope()
        for i,x in enumerate(changes[:2]+second[roles][2:]):
            masks=seen.update(i%2,1+i//2,x,i,i+1)
            check(seen.valid)
            if i>=2:
                for name,mask in zip(NAMES,masks,strict=True):
                    tally(counts,name,mask,roles[i])
                    tally(counts,name+'/'+str(roles[i]),mask,roles[i])
    return counts


def main(flags):
    index_raw=(v.ROOT/'index.json').read_bytes()
    check(v.sha256(index_raw).hexdigest()==v.INDEX)
    index=json.loads(index_raw)
    pred={k:capture(k,index) for k in v.MODES}
    # Independent recalculation of the actual operands and outputs.
    check(v.report()==read('reuse_outcomes'))
    doc=dict(index=v.INDEX,method=digest(LAB/'phase_request_scope.py'),
             script=digest(Path(__file__)),by_mode={},changes={},sealed={})
    bucket={}
    for k in v.MODES:
        doc['sealed'][k]=v.sha256(pack([r[2:4] for r in pred[k].values()])).hexdigest()
        doc['by_mode'][k],bucket[k]=join(k,pred[k],index)
        print(k,dict(doc['by_mode'][k]['session/transition']))
    for x,y in permutations(v.MODES,2):
        doc['changes'][x+'_'+y]=mix(bucket[x],bucket[y])
    save('scope137b_result',doc,flags)


if __name__=='__main__':
    main(sys.argv[1:])
