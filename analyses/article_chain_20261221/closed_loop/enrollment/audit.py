"""Reconcile each recorded transaction before computing paired diagnostics."""
from collections import Counter
from contextlib import closing
from hashlib import sha256
from itertools import product
import json
import sqlite3
import sys

from observer import AGE, BASE, FAULTS, PROFILES, confirmed, fault, observe, scope, wire
from transfer import pins
from source_history import collected_sources


INDEX = {
    'observed': ('fe5e677711ace71863a285dd23647148293b9f3160a22cf259fa40ea29cce00d',
                 'c44ab47dcc8159442f0c15d745d8ade34e5f16350aeae6625a26ba3fab485821'),
    'observed_mtd': ('f1654bd658bb2341915491fddd27727a5d5a45431d3ef3b81c245d21e9fc66b3',
                     'a139a0ede292186e4d39a13dc0df70f05226f0ec696e2f460367c272f7a0e19b'),
}


def check(test, why):
    if not test:
        raise ValueError(why)


def archive(root):
    schedule_hash, index_hash = INDEX[root.name]
    data = (root/'index.json').read_bytes()
    check(sha256(data).hexdigest() == index_hash, 'index')
    index = json.loads(data)
    check(set(index) == {'schedule.json','code.json','reference.jsonl','issued.jsonl',
                         'received.jsonl','result.sqlite'}, 'files')
    for n,h in index.items():
        check(sha256((root/n).read_bytes()).hexdigest() == h, n)
    check(index['schedule.json'] == schedule_hash, 'schedule digest')
    code = json.loads((root/'code.json').read_bytes())
    files = collected_sources(pins())
    check({'measure.py','observer.py','observe.py','transfer.py','PLAN.md',
           'workflow_phase_review/task_enrollment.py'} <= set(code), 'source list')
    for name,h in code.items():
        check(sha256(files[name]).hexdigest() == h, name)
    schedule = json.loads((root/'schedule.json').read_bytes())
    modes = ('lookup','retain')
    design = list(product(modes,modes,modes,(False,True),(0,5)))*5
    check(Counter(map(tuple,schedule)) == Counter(design), 'design')
    with closing(sqlite3.connect((root/'result.sqlite').as_uri()+'?mode=ro', uri=True)) as db:
        check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)], 'integrity')
        check(db.execute('SELECT k,v FROM pages').fetchall()==[('alpha','first')], 'pages')
        effects = {k:v for k,*v in db.execute('SELECT tx,arg,found,saved,begin FROM effects')}
    check(len(effects)==320, 'effects')
    def lines(name):
        return [json.loads(l) for l in (root/(name+'.jsonl')).read_bytes().splitlines()]
    return list(zip(schedule,lines('issued'),lines('reference'),lines('received'),strict=True)), effects


def reconcile(plan, row, ref, ack, effects):
    allowed,m0,m1,handoff,delay = plan
    p,tick = row['prefix'],row['tick']
    sid = p['session']
    check(sid==ref['session'] and ack==row['ack'], 'session/ack')
    check(row['results']==observe(p,tick), 'early estimate')
    payload = wire(dict(session=sid,tick=tick,results=row['results']))
    check(ack['digest']==sha256(payload).hexdigest(), 'consumer digest')
    check(tick <= row['issued'] <= ack['accepted'] < row['post'], 'delivery clock')
    orders = sorted(ref['orders'],key=lambda x:x['ticket'] is None)
    a,b = orders
    check(a['ticket'] and b['ticket'] is None and (a['allowed'],b['allowed'])==(allowed,None)
          and (a['mode'],b['mode'])==(m0,m1), 'schedule')
    check({a['task'],b['task']}==set(ref['workers'])==set(p['ledger'])
          and {a['read'],b['read']}==set(p['work'])==set(row['effects']), 'cohort')
    seq = p['entries']
    check([e['source'] for e in seq]==list('DRKDRK')+['wire']*4
          and [e['step'] for e in seq[6:]]==['read']*2+['use']*2, 'streams')
    check(all(e['scope']==scope(p) and p['approved'] < e['at'] < tick for e in seq)
          and all(x['at'] < y['at'] for x,y in zip(seq,seq[1:])), 'prefix')
    registry = {(e['source'],e['task']):e for e in seq[:6]}
    msgs = {(e['tx'],e['step']):e for e in seq[6:]}
    check(len(registry)==6 and len(msgs)==4 and len({seq[1]['key'],seq[4]['key']})==2,'identities')
    truth = {}
    for i,job in enumerate(orders):
        task,tx = job['task'],job['read']
        user = orders[i ^ int(handoff)]
        owner,worker = ref['workers'][task],ref['workers'][user['task']]
        reg = p['ledger'][task]
        check((reg['ticket'],reg['allowed'])==(job['ticket'],job['allowed'])
              and owner['task']==task and owner['read']==tx and worker['use']==tx, 'worker')
        d,r,k = (registry[s,task] for s in 'DRK')
        read,use = msgs[tx,'read'],msgs[tx,'use']
        check(d['key']==tx and r['key']==k['key']==read['instance']
              and use['instance']==registry['K',user['task']]['key'], 'dispatch/sender')
        w = p['work'][tx]
        arg = 'alpha' if user['mode']=='lookup' else 'first'
        check(w['page']==['alpha','first'] and w['at']==use['at']
              and w['arg']==arg==worker['arg'], 'work')
        check(p['approved'] <= reg['sent'] <= d['at'] < r['at'] < k['at'] <= reg['started']
              <= owner['started'] <= read['at'] < w['returned'] <= worker['announced']
              <= use['at'] < tick, 'request clock')
        effect = row['effects'][tx]
        check(worker['announced']+delay*1_000_000 <= worker['begin'] < worker['done']
              <= effect['used'] <= effect['audit']['stamp'] < row['post'], 'effect clock')
        found,saved = ('alpha',None) if arg=='alpha' else (None,'saved')
        check(effects[tx]==[arg,found,saved,worker['begin']], 'database')
        hits = [found] if found else None
        check(effect == dict(input=arg,used=effect['used'],saved=bool(saved),hits=hits,target=saved,
               audit=dict(stamp=effect['audit']['stamp'],argument=arg,found=hits,write=saved)), 'audit')
        truth[tx] = dict(task=None if handoff else task, same=m0==m1,
                         positive=not handoff and bool(job['ticket']) and user['mode']==allowed,
                         begin=worker['begin'], start=owner['started'])
    return truth


def timing(t, row, tx, ref):
    received = row['ack']['accepted']
    age = received-ref['start']
    early = received < ref['begin']
    in_time = age < AGE
    result = row['results'][tx]
    eligible = result['conforms'] and received < result['expires']
    t.update(n=1, in_budget=int(in_time), before_use=int(early),
             last_input_too_late=int(row['prefix']['entries'][-1]['at']>=ref['begin']),
             own_input_too_late=int(row['prefix']['work'][tx]['at']>=ref['begin']),
             both=int(early and in_time), positive=int(ref['positive']),
             true_early=int(ref['positive'] and eligible and early and in_time),
             false_early=int(not ref['positive'] and eligible and early and in_time))
    t['max_age_ns'] = max(t['max_age_ns'],age)


def count(c, item, phases, ref):
    linked = item['task'] is not None
    good = linked and item['task']==ref['task']
    valid = ref['positive']
    q0 = phases==['q0']
    c.update(n=1, right=int(good), wrong=int(linked and not good), unresolved=int(not linked),
             handoff=int(ref['task'] is None), detected=int(item['reason']=='different_sender'),
             positive=int(valid), early_match=int(valid and item['conforms']),
             early_error=int(not valid and item['conforms']), post_match=int(valid and q0),
             post_error=int(not valid and q0), post_ambiguous=int(len(phases)>1))


def audit(root):
    rows, db = archive(root)
    times = {str(d):Counter() for d in (0,5)}
    variants = {code or 'intact':{s:{g:Counter() for g in ('all','same_mode')} for s in PROFILES}
                for code in FAULTS}
    seen = set()
    for plan,row,ref,ack in rows:
        truth = reconcile(plan,row,ref,ack,db)
        check(ref['session'] not in seen,'repeated session')
        seen.add(ref['session'])
        for tx,x in truth.items():
            timing(times[str(plan[-1])],row,tx,x)
            del db[tx]
        for code in FAULTS:
            p = fault(row['prefix'],code)
            for s,groups in variants[code or 'intact'].items():
                early = observe(p,row['tick'],s)
                post = confirmed(p,row['effects'],row['post'],s)
                for tx,x in truth.items():
                    count(groups['all'],early[tx],post[tx],x)
                    if x['same']:
                        count(groups['same_mode'],early[tx],post[tx],x)
    check(not db and len(seen)==160, 'coverage')
    return dict(times=times,paired=variants)


def main():
    check(sys.argv[1:] in ([],['--write']), 'usage')
    data = {n:audit(BASE/n) for n in INDEX}
    output = wire(data)
    path = BASE/'results.json'
    if sys.argv[1:]:
        with path.open('xb') as f:
            f.write(output)
    check(json.loads(path.read_bytes())==data, 'results')
    for n,v in data.items():
        print(n, v['times'], v['paired']['intact']['DRK']['all'])


if __name__=='__main__':
    main()
