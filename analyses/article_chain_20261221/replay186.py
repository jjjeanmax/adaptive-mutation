"""Exercise the holder protocol on the same recorded, benign local inputs.

Every service result was checked by score185. This replay assigns logical
ordering slots, not measured latencies. Labels enter the tally only.
"""
from collections import Counter, defaultdict
from io import BytesIO
from pathlib import Path
import sys

import review186 as review
import score185 as saved
import score184c as comparison
from phase_request_resilient import recent
from score185 import check, c, digest, HERE, save

VARIANTS = ('no_object','alternate','recover','recover_repeat')


def inputs(groups,tape,lost,variant):
    check(variant in VARIANTS)
    n = 0
    for (tick,batch),(_,arms) in zip(groups,tape,strict=True):
        tick += 10  # constant origin shift for an intake with archived time zero
        calls,links = [],[]
        for p,item,link in batch:
            q = item.query
            entry = dict(q._asdict(),session='s',task='batch',version=1,service=item.service)
            if lost[p]:
                del entry['resource']
            calls.append(entry)
            links.append(link._asdict())
        proofs = [dict(x,received=tick-1,expires=tick+3) for x in calls]
        yield dict(at=tick,calls=calls,assignments=proofs)
        # Read the service result only on resumption after publication.
        records = []
        for (p,item,link),call,receipt in zip(batch,calls,arms[2][4],strict=True):
            if not lost[p]:
                continue
            n += 1
            if variant=='no_object' or (variant=='alternate' and n%2==0):
                continue
            slot, remainder = divmod(receipt[2]-1,256)
            loc,verb = divmod(slot,2)
            host,resource = divmod(loc,256)
            check(remainder==0 and host==item.service and resource==item.query.resource
                  and item.query.method==('GET','POST')[verb])
            receipt_fields = {k:v for k,v in call.items() if k!='repeated'}
            records.append(dict(receipt_fields,resource=resource,received=tick+1,after=link.after))
        yield dict(at=tick,links=links,resources=records,delivered=tick+2)


def replay(groups,tape,lost,variant):
    # The sensor computes the optional bit against closed *visible* history
    # only. All other variants use byte-identical intakes without this bit.
    state = review.observation.Tasks(0)
    count = 0
    sink = BytesIO()
    def feed():
        nonlocal count
        sent = 0
        for line in inputs(groups,tape,lost,variant):
            if 'calls' in line:
                if variant=='recover_repeat':
                    for x,(_,item,_) in zip(line['calls'],groups[sent][1],strict=True):
                        if 'resource' not in x:
                            scope = review.observation.wire.Scope('s','batch',1)
                            owner = state.states.get(scope)
                            past = owner.windows.get(x['before'],()) if owner else ()
                            x['repeated'] = item.query.resource in recent(past,x['service'])
                sent += 1
            else:
                count += len(line['resources'])
            yield review.pack(line)+b'\n'
    _,groups_seen = review.observation.run(feed(),review.Output(sink),0,task_type=lambda _:state)
    rows = review.original._rows(sink.getvalue())
    check(not state.retired and groups_seen==len(groups) and len(rows)==len(lost))
    got = {row['request']:row['mask'] for row in rows if row['bound']}
    check(len(got)==len(rows))
    return bytes(got[item.query.request] for _,g in groups for _,item,_ in g),count


def tally(cell,refs,pairs,masks,base):
    for p,r in enumerate(refs):
        q = r[3]
        expected = 1<<q
        x,y = masks[p],base[p]
        for tag in ('all',f'q{q}'):
            cell[tag].update(n=1,right=int(x==expected),excluded=int(not x&expected),
                ambiguous=int(x!=expected and x&expected!=0),false_quiet=int(q!=0 and x==1),
                gained=int(x==expected!=y),lost=int(y==expected!=x),
                new_error=int(not x&expected and bool(y&expected)),
                rescued=int(not y&expected and bool(x&expected)))
    for q,a,b in pairs:
        check(refs[a][3]==0 and refs[b][3]==q)
        cell['pairs'].update(n=1,right=int(masks[a]==1 and masks[b]==1<<q))


def run(root):
    check(review.profile()==review.PIN and digest(HERE/'sealed184c.json')==comparison.SEAL)
    ref = c.read('sealed184c')['entries']
    scores,counts = defaultdict(lambda:defaultdict(Counter)),defaultdict(Counter)
    for i,tag,groups,tape,refs,pairs,lost in saved.verified(root):
        if not tag.endswith('/256'):
            continue
        mode = tag.split('/')[0]
        groups = list(groups)
        check([p for _,g in groups for p,_,_ in g]==list(range(len(refs))))
        wanted = c.recover(ref[f'r08b/{mode}/{i}'],3)[2]
        for v in VARIANTS:
            key = mode+'/'+v
            masks,n = replay(groups,tape,lost,v)
            if v=='no_object':
                base = masks
            if v=='recover_repeat':
                check(masks==bytes(wanted))
            if mode=='clean':
                check(masks==base)
            counts[key].update(records=len(masks),groups=len(groups),missing=sum(lost),restored=n)
            tally(scores[key],refs,pairs,masks,base)
    check(len(scores)==12 and review.profile()==review.PIN)
    for key,cell in scores.items():
        check(cell['all']['n']==6088 and cell['pairs']['n']==328 and counts[key]['groups']==5120)
        for label in ('all',*(f'q{q}' for q in range(6))):
            a = cell[label]
            check(a['right']+a['ambiguous']+a['excluded']==a['n'])
    return dict(profile=review.PIN,log=saved.TIME,comparison=comparison.SEAL,
                by_mode=counts,scores=scores,timeliness=None,corporate_validation=None)


if __name__=='__main__':
    save('replay186',run(Path(sys.argv[1])),sys.argv[2:])
