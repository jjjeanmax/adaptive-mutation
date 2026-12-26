"""Join the frozen evidence with the archived labels and check the local clocks."""
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
import sys

import live205 as trial
import predict205 as p
from predict205 import HERE, check, c, save, digest, previous
from score204b import unpack
from phase_request_history import LIMIT
import limits205 as bound

SEAL = 'a5250d36c169477873da3817c82d8bab368821ef42f51bad29856ea91e084936'
LIVE = '036cbbb657af49cd70de00e78820dd23f36ef14b173db19a08fbdb1203e0f52e'


def measure(target,x,q,old):
    truth = 1<<q
    target.update(n=1,correct=int(x==truth),excluded=int(not x&truth),
                  wrong=int(x.bit_count()==1 and x!=truth),
                  uncertain=int(x.bit_count()!=1),changed=int(old!=x),
                  new_exclusion=int(bool(old&truth) and not x&truth))


def joined(root,doc):
    check(doc['pins']==p.pins() and tuple(doc['methods'])==p.METHODS)
    earlier = c.read('score204c')['counts']
    tables = defaultdict(lambda:defaultdict(Counter))
    first_cases = defaultdict(list)
    for i,rec in enumerate(p.p.archives.m.source(root)):
        refs = previous.b.reference(rec)
        first = previous.b.firsts(rec,refs)
        pairs,_ = previous.b.groups(refs)
        for mode in p.MODES:
            for case in p.CASES:
                name = f'{mode}/{case}'
                items = doc['jobs'].pop(f'{mode}/{i}/{case}')
                rows = [unpack({'masks':v},len(refs)) for v in items]
                base = rows[0]
                check(base==rows[3]==rows[4])
                for j in sorted(first):
                    if refs[j][3]==1:
                        first_cases[name].append([i,j,*[r[j] for r in rows]])
                for kind,col in zip(p.METHODS,rows,strict=True):
                    table = tables[name+'/'+kind]
                    for j,(x,old) in enumerate(zip(col,base,strict=True)):
                        q = refs[j][3]
                        check(x==old or old==3 and x==2)
                        for metric in ('all',f'q{q}',*([f'first_q{q}'] if j in first else [])):
                            measure(table[metric],x,q,old)
                    for q,l,r,_ in pairs:
                        for metric in ('pairs',f'pair_q{q}'):
                            table[metric].update(n=1,correct=int(col[l]==1 and col[r]==1<<q))
    check(not doc['jobs'])
    for k,t in tables.items():
        check(t['all']['n']==6088 and t['first_q1']['n']==28)
        if k.endswith('/base'):
            expected = earlier[k[:-4]+'failed']
            for metric,vals in t.items():
                for field in ('n','correct','excluded'):
                    if field in vals:
                        check(vals[field]==expected[metric][field])
        t['gates'] = [int(5*r['correct']>=4*r['n']>0 and 20*r['excluded']<=r['n'])
                      for r in (t[f'q{i}'] for i in range(6))]
    return dict(counts=tables,first_q1=first_cases)


def on_time(t,baseline,received):
    # No extra credit for delaying the work or for an issue before actual receipt.
    return (received<=t[5]<t[6] and
            t[5]-t[0]<min(LIMIT,baseline[6]-baseline[0]))


def order_from(data):
    scope,line,one,two,services,consumer,received,expires = data
    return trial.Order(tuple(scope),line,one,two,tuple(services),consumer,received,expires)


def local(doc):
    check(doc['pins']==trial.pins())
    scores = defaultdict(Counter)
    samples = defaultdict(list)
    prior = 0
    same = []
    for i,((n,reverse,rep),(pair,data,arm,control,run)) in enumerate(
            zip(trial.design(),doc['records'],strict=True)):
        check(arm==rep%2)
        h = (1,0) if reverse else (0,1)
        scope = f's{i}',f't{i}',1
        calls = tuple(trial.Work(*scope,str(i*2+j),s,j) for j,s in enumerate(h))
        check(list(map(list,calls))==pair and len(control)==len(run)==2)
        order = order_from(data)
        check(order[:6]==(scope,scope[0],calls[0].request,calls[1].request,h,trial.CONSUMER))
        for rows in ((run,control) if arm else (control,run)):
            for times,size,value,_ in rows:
                check(len(times)==8 and prior<=times[0] and sorted(times)==times)
                check(size==n and value==sum(j%13+1 for j in range(n)))
                prior = times[-1]
        earlier = 0
        e = p.FirstRead(scope,trial.CONSUMER)
        for j,(item,ref) in enumerate(zip(run,control,strict=True)):
            t,_,_,((entered,issued,answers),received) = item
            z = ref[0]
            check(ref[3] is None and t[0]<=entered<=issued<=received and earlier<=received)
            earlier = received
            if j:
                check(entered>=run[0][0][-1] and t[0]-run[0][0][0]<=LIMIT)
                first = trial.Intake(trial.Query(calls[0].request,scope[0],0,'GET'),h[0])
                second = trial.Intake(trial.Query(calls[1].request,scope[0],1,'GET'),h[1])
                batches = [(run[0][0][0],((0,first,trial.Link(calls[0].request,scope[0])),)),
                           (t[0],((1,second,trial.Link(calls[1].request,scope[0])),))]
                same.append(dict(bound.descriptions(batches,['/info',None],[200,200]))[1])
            w = calls[j]
            field = trial.Intake(trial.Query(w.request,w.session,w.resource,'GET'),w.service)
            proof, = e.begin(t[0],(field,),complete=True)
            check(list(proof.alternatives(answers[0],t[0],order,trusted=True))==answers)
            check(e.close((trial.Link(w.request,w.session),),{w.request:200},
                          {w.request:True},verified=True))
            values = dict(zip(p.METHODS[:4],answers,strict=True))
            for variant,other in [('missing',None),('late',order._replace(received=t[0])),
                                  ('other',order._replace(scope=('other',scope[1],1))),
                                  ('obsolete',order._replace(expires=t[0]))]:
                values[variant] = proof.alternatives(answers[0],t[0],other,trusted=True)[3]
                check(values[variant]==answers[0])
            ok = on_time(t,z,received)
            for tag in ('all',str(j),f'{j}/{n}'):
                scores[tag].update(n=1,timely=int(ok),before_use=int(received<t[6]),
                                   sampled=int(received<=t[5]),before_end=int(received<t[7]),
                                   timely_order=int(order.received<t[0]<order.expires),
                                   issued_before_use=int(issued<t[6]),within=int(received-t[0]<LIMIT))
                for label,v in [('issued',issued-t[0]),('received',received-t[0]),
                                ('paired',z[6]-z[0]),('use',t[6]-t[0])]:
                    samples[tag+'/'+label].append(v)
                for kind,x in values.items():
                    target = scores[tag+'/'+kind]
                    measure(target,x,0,answers[0])
                    target.update(timely_correct=int(ok and x==1),timely_wrong=int(ok and not x&1))
    check(same==[r[0] for r in bound.hypothetical()])
    return dict(counts=scores,median_ns={k:median(v) for k,v in samples.items()},
                matched_control_views=len(same))


def audit(root):
    check(digest(HERE/'sealed205.json')==SEAL and digest(HERE/'live205.json')==LIVE)
    return dict(seal=SEAL,live=LIVE,archive=joined(root,c.read('sealed205')),
                local=local(c.read('live205')),external_incidents=None)


if __name__=='__main__':
    save('score205',audit(Path(sys.argv[1])),sys.argv[2:])
