"""Reconcile private task records, kernel observations, SQL effects and receipts."""
from collections import Counter
from contextlib import closing
from hashlib import sha256
from itertools import product
import json
import sqlite3
import sys

from observe import ARMS, AGE, HERE, LAB, PHASES, wire, estimate
from source_history import original


PIN = '9bb870644936e521581f452e5f29015c3f1e17546c36daa9c9a827b34732f4ff'
PLAN = 'f7d1d9655f4b6df51d51101aaac8b89509d5fccd6f8c7c292b821019579d2b6b'


def check(ok):
    if not ok:
        raise ValueError('archive mismatch')


def load():
    folder = HERE/'observed'
    raw = (folder/'index.json').read_bytes()
    check(sha256(raw).hexdigest()==PIN)
    index = json.loads(raw)
    check(set(index)=={'code.json','schedule.json','received.jsonl','reference.jsonl',
                       'result.sqlite','issued.jsonl'} and index['schedule.json']==PLAN)
    for name,pin in index.items():
        check(sha256((folder/name).read_bytes()).hexdigest()==pin)
    for name,pin in json.loads((folder/'code.json').read_bytes()).items():
        src = (LAB if '/' in name else HERE)/name
        check(sha256(original(name,src.read_bytes().replace(b'\r\n',b'\n'))).hexdigest()==pin)
    schedule = json.loads((folder/'schedule.json').read_bytes())
    modes = ('lookup','retain')
    check(Counter(map(tuple,schedule))==Counter(list(product(modes,modes,modes,(False,True)))*10))
    with closing(sqlite3.connect((folder/'result.sqlite').as_uri()+'?mode=ro', uri=True)) as db:
        check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)])
        check(db.execute('SELECT * FROM pages ORDER BY k').fetchall()==[
            ('alpha','first'),('beta','second'),('gamma','third')])
        effects = {k:tuple(rest) for k,*rest in db.execute('SELECT tx,arg,found,saved FROM effects')}
    def read(name):
        return [json.loads(x) for x in (folder/(name+'.jsonl')).read_bytes().splitlines()]
    return schedule,read('issued'),read('reference'),read('received'),effects


def truth(f, private, condition, effects):
    # Neither the declared task, the kernel messages nor the predictions are an oracle.
    approved,m0,m1,swap = condition
    workers,launch = private['workers'],f['launch']
    check(private['session']==f['session'] and len(launch)==2 and workers.keys()==launch.keys())
    holder, = [t for t,w in launch.items() if w['ticket']]
    check(launch[holder]['allowed']==approved and len(set(w['instance'] for w in launch.values()))==2)
    reads = {w['read']:t for t,w in workers.items()}
    uses = {w['use']:t for t,w in workers.items()}
    check(len(reads)==2 and reads.keys()==uses.keys()==f['work'].keys()==private['finish'].keys())
    result={}
    for tx,a in reads.items():
        b = uses[tx]
        first, last = workers[a],workers[b]
        check((a!=b)==swap and a==first['task'] and b==last['task'])
        arg, hit, target = effects.pop(tx)
        check(arg==last['argument'])
        if (arg,hit,target)==('alpha','alpha',None):
            actual='lookup'
        else:
            check((arg,hit,target)==('first',None,'saved'))
            actual='retain'
        check(actual==(m0 if b==holder else m1))
        check(launch[a]['started']<=first['started']<=last['request']<last['boundary']<last['completed'])
        result[tx]=dict(first=a,last=b,valid=a==b==holder and actual==approved,kind=actual,
                        start=first['started'],end=last['boundary'],done=last['completed'])
    return result


def verify_observations(f, private, labels):
    check(len(f['messages'])==4)
    for tx,r in labels.items():
        w=f['work'][tx]
        launch=f['launch']
        check(w['declared']==r['first'] and w['page']==['alpha','first'])
        def event(step,task):
            m, = [x for x in f['messages'] if x['transaction']==tx and x['step']==step]
            check(m['instance']==launch[task]['instance'])
            return m['received_ns']
        follow=private['workers'][r['last']]
        finish=private['finish'][tx]
        check(finish['instance']==launch[r['last']]['instance'] and finish['transaction']==tx
              and finish['step']=='finish' and r['end']<=finish['received_ns']<r['done'])
        check(f['approved']<=launch[r['first']]['sent']<=launch[r['first']]['started']<=r['start']
              <=event('read',r['first'])==w['read']<w['returned']<=follow['request']
              <=event('use',r['last'])<=w['used']<=w['audit']['stamp']<=f['cut'])
        check(w['input']==follow['argument']==w['audit']['argument']
              and w['hits']==w['audit']['found'] and w['target']==w['audit']['write'])
        check(w['saved']==(r['kind']=='retain') and (w['hits'],w['target'])==
              ((None,'saved') if w['saved'] else (['alpha'],None)))


def audit():
    schedule, predictions, references, receipts, effects=load()
    check(len(receipts)==800 and len(effects)==320)
    seen=set()
    stats={arm:Counter() for arm in ARMS}
    delays={arm:[] for arm in ARMS}
    accepted=0
    receipt=iter(receipts)
    for condition,row,priv in zip(schedule,predictions,references,strict=True):
        f=row['prefix']
        check(f['session'] not in seen and accepted<f['cut']<row['tick'])
        seen.add(f['session'])
        check(sorted(row['variants'])==sorted(row['delivered'])==sorted(ARMS))
        ref = truth(f,priv,condition,effects)
        verify_observations(f,priv,ref)
        accepted=row['tick']
        for arm in row['variants']:
            result=row['delivered'][arm]
            decoded=estimate(f,arm,row['tick'])
            check(decoded==result['answer'] and accepted<=result['issued']<=result['accepted'])
            accepted=result['accepted']
            code=wire(dict(session=f['session'],arm=arm,tick=row['tick'],answer=decoded))
            check(next(receipt)==dict(accepted=accepted,digest=sha256(code).hexdigest()))
            for tx,r in ref.items():
                answer=decoded[tx]
                phase=answer['phases']
                positive=phase==['q0']
                check(positive or len(phase)>1)
                delay=accepted-r['start']
                valid=r['valid']
                identified=answer['task'] is not None
                bound=identified and answer['task']==r['first']==r['last']
                changed=r['first']!=r['last']
                counted=positive and valid and bound
                usable=(delay<AGE and accepted<r['end']
                        and (not positive or accepted<answer['expires']))
                mode='q3' if r['kind']=='lookup' else 'q5'
                pair=phase==['q0',mode]
                check(positive or pair or phase==list(PHASES))
                delays[arm].append(delay)
                order=answer['order_only']
                stats[arm].update(n=1, eligible=valid, changed=changed,
                    observed_lookup=(r['kind']=='lookup'), observed_retain=(r['kind']=='retain'),
                    narrower_than_all_bound=bool(bound and (pair or positive)),
                    explicit_unresolved=len(phase)==len(PHASES),
                    pair_lookup_bound=pair and bound and mode=='q3',
                    pair_retain_bound=pair and bound and mode=='q5',
                    bound=bound, misbound=identified and not bound, no_link=not identified,
                    detected_change=changed and answer['identity']=='different_sender',
                    order_correct=order and valid and bound,order_wrong=order and not (valid and bound),
                    correct=counted,wrong=positive and not counted,unknown=not positive,
                    mechanism_pair=pair,mechanism_pair_bound=pair and bound,
                    wrong_after_handoff=positive and changed,
                    timely=usable,timely_correct=usable and counted, expired=positive and accepted>=answer['expires'],
                    after_boundary=accepted>=r['end'],after_end=accepted>=r['done'],over_budget=delay>=AGE)
    check(not effects and len(seen)==160)
    for arm,values in delays.items():
        values.sort()
        stats[arm].update(p95_ns=values[303],max_ns=values[-1])
    return stats


if __name__=='__main__':
    data=audit()
    path=HERE/'result.json'
    check(json.loads(path.read_bytes())==data)
    for arm,item in data.items():
        print(arm,dict(item))
