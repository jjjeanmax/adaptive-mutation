"""Audit intake33 on the original node clocks, independently of its estimator.

The individual and paired projections are fixed before joining the plan and
the reference. They have no measured dispatch. Only the original checked
answer has measured issue, acceptance and application. The per-cell upper
bounds apply to deterministic rules on the listed features only.
"""
from collections import Counter, defaultdict
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys
from typing import NamedTuple

BASE = Path(__file__).resolve().parent
TRIAL = BASE/'closed_loop'/'intake33'
PINS = {
    'observed': '3a3f551bebaa5111c597e647252049ad741b026d8a66618ba503c72e52f9d8eb',
    'observed_mtd': '16603ee832edbec66b5a1d6823595a78c377887516158e5520011f025be2af87',
}
AGE = 250_000_000
ACTION = ('', 'items', 'access', 'lookup', 'channel', 'retain')
SERVICE = ('', 'index', 'membership', 'match', 'relationship', 'copy')
ALL = tuple(f'q{i}' for i in range(6))


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def wire(x):
    return (json.dumps(x, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()


def pinned(folder):
    source = (folder/'index.json').read_bytes()
    check(sha256(source).hexdigest()==PINS[folder.name], 'unknown index')
    index = json.loads(source)
    check(set(index)=={'code.json','schedule.json','result.sqlite','issued.jsonl',
                       'reference.jsonl','received.jsonl'}, 'wrong inventory')
    for name,pin in index.items():
        check(sha256((folder/name).read_bytes()).hexdigest()==pin, 'file changed: '+name)
    code = json.loads((folder/'code.json').read_bytes())
    old = TRIAL.parent/'delivery30'
    for name,path in {'measure.py':TRIAL/'measure.py','adapter.py':TRIAL/'adapter.py',
                      'processes.py':old/'measure.py','history.py':old/'adapter.py'}.items():
        check(sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()==code[name],
              'wrong observation semantics: '+name)


class Document(NamedTuple):
    session: str
    task: str
    version: int
    ticket: str
    created: int
    available: int
    expires: int
    target: str
    action: str


def visible(doc, t):
    return (doc is not None and doc.created < doc.available < t < doc.expires)


def project(doc, t, other=None):
    """No identity value or instant is a feature. None never indicates inequality."""
    if not visible(doc,t):
        return ('unknown', None)
    if (not visible(other,t) or other.session!=doc.session or other.task==doc.task
            or other.version!=doc.version or other.ticket==doc.ticket):
        return (doc.action, None)
    return (doc.action, other.target==doc.target)


def instruction(f, row, doc):
    sid, task, v = f['sid'], row['task'], f['v']
    check(doc==row['instruction'] and doc['kind']=='original_instruction'
          and doc['binding']==['node',sid,f['epoch'],'resource','monotonic']
          and doc['operation_id']==doc['tx']==row['tx'] and doc['task_id']==task
          and doc['operation_version']==v and doc['root']==row['root']
          and doc['job']==row['job'] and doc['process']==row['actor']
          and doc['endpoint']=='store' and doc['action'] in ACTION[1:]
          and doc['ticket'] and doc['target'], 'instruction binding')
    check(all(type(t) is int for t in (doc['asof_ns'],row['at'],doc['end_ns']))
          and f['begin']<doc['asof_ns']<row['at'] and
          doc['end_ns']==doc['asof_ns']+AGE, 'intake clock')
    return Document(sid,task,v,doc['ticket'],doc['asof_ns'],row['at'],
                    doc['end_ns'],doc['target'],doc['action'])


def freeze(folder, db):
    """First pass. Do not query assignments of roles, service outputs or receipts."""
    docs = {tx:json.loads(raw) for tx,raw in db.execute('SELECT tx,doc FROM orders')}
    check(len(docs)==5760, 'order count')
    sessions, tickets, rows = set(),set(),[]
    for raw in (folder/'issued.jsonl').read_bytes().splitlines():
        logs = json.loads(raw)
        check(len(logs)==2, 'missing version')
        first = logs[0]['info']
        check(first['sid'] not in sessions and len(set(first['tasks']))==2, 'session')
        sessions.add(first['sid'])
        for v,log in enumerate(logs,1):
            f = log['info']
            check(f['v']==v and f['sid']==first['sid'] and f['epoch']==first['epoch']
                  and f['tasks']==first['tasks']==[r['task'] for r in f['rows']]
                  and len(f['rows'])==2, 'pair')
            pair = [instruction(f,r,docs.pop(r['tx'])) for r in f['rows']]
            for i,(r,doc) in enumerate(zip(f['rows'],pair,strict=True)):
                check(doc.ticket not in tickets, 'duplicate ticket')
                tickets.add(doc.ticket)
                other = pair[1-i]
                # All projections have strict individual time limits.
                keys = {k:project(doc,r[k],other) for k in ('sent','start')}
                individual = project(doc,r['start'])
                rows.append((log, i, doc, other, individual, keys))
    check(not docs and len(sessions)==1440 and len(rows)==5760, 'incomplete intake')
    return rows


def labels(db, folder):
    plans = {(t,v):(dest,mode,svc,t0) for t,v,dest,mode,svc,t0 in
             db.execute('SELECT task,v,selected,mode,service,stamp FROM plan')}
    products = {tx:(sid,dest,slot,json.loads(value),t) for sid,tx,dest,slot,value,t in
                db.execute('SELECT sid,tx,dest,slot,value,stamp FROM readback')}
    check(len(plans)==len(products)==5760, 'outcomes')
    refs = (folder/'reference.jsonl').read_bytes().splitlines()
    acks = (folder/'received.jsonl').read_bytes().splitlines()
    for spec,lref,lack in zip(json.loads((folder/'schedule.json').read_bytes()),refs,acks,strict=True):
        ref = json.loads(lref)
        for v,(jobs,receipts) in enumerate(zip(ref['jobs'],json.loads(lack),strict=True),1):
            for i,(job,ack) in enumerate(zip(jobs,receipts,strict=True)):
                yield ref['session'],v,i,spec[i],job,ack,plans,products


def verify(record, label):
    log,i,doc,other,individual,keys = record
    sid,v,slot,design,job,ack,plans,products = label
    f = log['info']
    r = f['rows'][i]
    tx,task = r['tx'],r['task']
    check((sid,v,slot,ack['tx'])==(doc.session,doc.version,i,tx), 'receipt mismatch')
    dest,mode,service,t0 = plans.pop((task,v))
    check((dest,mode,service,t0)==(job['selected'],job['mode'],job['service'],f['begin'])
          and mode==job['channel_seen'] and mode in ('case','routine') and dest==r['target'],
          'independent execution log')
    step = SERVICE.index(service)
    phase = step if mode=='case' else 0
    check(step and phase==design[v-1] and step==(phase or design[2])
          and ACTION[step]==doc.action, 'wrong teaching role')
    rsid,cell,position,value,stamp = products.pop(tx)
    expected = {1:['alpha'],2:True,3:['alpha',['record'],None],
                4:['peer',tx,'store'],5:['first',None,dest]}[step]
    check((rsid,cell,position,value)==(sid,dest,2*(v-1)+i,expected)
          and r['field']==('','items','access','content','channel','content')[step]
          and ('returned' in r)==(step in (3,5)), 'wrong product')
    start = r['start']
    check(all(type(x) is int for x in (r['sent'],r['started'],start,f['cut'],r['verified'],
          log['tick'],log['issued'],ack['accepted'],ack['checked'],ack['applied'],ack['written'],stamp))
          and doc.available<r['sent']<r['started']<=start<f['cut']<r['verified']<log['tick']
          <log['issued']<ack['accepted']<=ack['checked']<=ack['applied']<ack['written']<stamp,
          'clock order')
    if 'returned' in r:
        check(all(type(r[k]) is int for k in ('returned','used','audited'))
              and start<r['returned']<r['used']<=r['audited']<f['cut']
              and r['readback']==value, 'content order')
    packet = dict(identity=[sid,f['epoch'],task,tx,v,r['root'],r['actor']],target=dest,
                  tick=log['tick'],issued=log['issued'],answers=log['replies'][task])
    check(sha256(wire(packet)).hexdigest()==ack['sha'], 'delivery digest')
    raw,_,expiry = packet['answers']['checked']
    check(consume(raw,expiry,t0,ack['checked'])==tuple(ack['answers']['checked']), 'checked answer')
    return ALL[phase],raw,expiry,ack


def consume(raw, expiry, begin, t):
    check(0<len(raw)==len(set(raw)) and set(raw)<=set(ALL), 'invalid phase set')
    if t>=begin+AGE or (len(raw)==1 and (expiry is None or t>=expiry)):
        return ALL
    return tuple(raw)


def bounds(cells):
    """Reject singletons whose one cell exhausts another phase's whole budget.

    This relaxes joint feasibility. A zero ceiling is exact since returning
    all six labels attains zero singletons without any exclusion.
    """
    totals = sum(cells.values(),Counter())
    possible = Counter()
    table = []
    for (action,same),counts in sorted(cells.items(),key=lambda z:str(z[0])):
        for q,n in counts.items():
            if all(p==q or 20*cost<=totals[p] for p,cost in counts.items()):
                possible[q]+=n
        table.append(dict(action=action,same=same,counts=counts))
    return dict(cells=table,totals=totals,ceiling={q:possible[q] for q in totals},
                best_without_budget=sum(max(g.values()) for g in cells.values()))


def outcome(c, name, phases, q, timely):
    c[name+'_right']+=int(tuple(phases)==(q,))
    c[name+'_timely_right']+=int(tuple(phases)==(q,) and timely)
    c[name+'_excluded']+=int(q not in phases)
    c[name+'_ambiguous']+=int(len(phases)>1)


def summarize(observations):
    cells = {key:defaultdict(Counter) for key in ('individual','paired','dispatch')}
    totals = defaultdict(Counter)
    elapsed = defaultdict(list)
    for record,q,raw,expiry,ack in observations:
        log,i,doc,other,individual,keys = record
        f = log['info']
        r = f['rows'][i]
        c = totals[q]
        c['n']+=1
        for key,signature in zip(cells,(individual,keys['start'],keys['sent']),strict=True):
            cells[key][signature][q]+=1
        c['both_at_dispatch']+=int(keys['sent'][1] is not None)
        c['both_at_start']+=int(keys['start'][1] is not None)
        c['one_at_start']+=int(visible(doc,r['start']))
        c['service_before_start']+=int(f['cut']<r['start'])
        c['destination_before_start']+=int(r['verified']<r['start'])
        c['target_matches_order']+=int(doc.target==r['target'])
        c['early_action_support_contains']+=int(q in (ALL[0],ALL[ACTION.index(individual[0])])
                                                  if individual[0]!='unknown' else True)
        deadline = min(f['begin']+AGE,doc.expires)
        times = dict(dispatch=r['sent'],start=r['start'],service=f['cut'],
                     verified=r['verified'],issued=log['issued'],accepted=ack['accepted'],
                     applied=ack['applied'])
        for event,t in times.items():
            c[event+'_doc_valid']+=int(visible(doc,t))
            c[event+'_within_deadline']+=int(t<deadline)
        outcome(c,'raw',raw,q,log['issued']<deadline)
        for event in ('issued','accepted','applied'):
            t = times[event]
            usable = consume(raw,expiry,f['begin'],t)
            outcome(c,event,usable,q,t<deadline)
        # The worker consumes at 'checked'. An application-time recalculation
        # is a separate comparison and must not silently replace that answer.
        original = tuple(ack['answers']['checked'])
        c['changed_by_application']+=int(original!=usable)
        outcome(c,'recorded',original,q,ack['applied']<deadline)
        if 'returned' in r:
            c['content_returns']+=1
            c['verified_before_return']+=int(r['verified']<r['returned'])
            c['applied_before_return']+=int(ack['applied']<r['returned'])
            for event in ('issued','accepted','applied'):
                c[event+'_before_use']+=int(times[event]<r['used'])
            outcome(c,'content_recorded',original,q,ack['applied']<deadline)
            c['content_right_before_use']+=int(original==(q,) and
                                             ack['applied']<min(deadline,r['used']))
            elapsed['applied_after_use'].append(ack['applied']-r['used'])
        else:
            c['no_use_timestamp']+=1
        for k,t in {'dispatch_after_intake':r['sent']-doc.available,
                    'start_after_intake':r['start']-doc.available,
                    'verified_after_start':r['verified']-r['start'],
                    'issued_after_start':log['issued']-r['start'],
                    'applied_after_start':ack['applied']-r['start'],
                    'applied_after_begin':ack['applied']-f['begin']}.items():
            elapsed[k].append(t)
    check(set(totals)==set(ALL) and all(totals[q]['n']==480 for q in ALL),'phase balance')
    def distribution(xs):
        a = sorted(xs)
        return dict(min=a[0],median_low=a[(len(a)-1)//2],median_high=a[len(a)//2],
                    p95_nearest_rank=a[(95*len(a)+99)//100-1],max=a[-1])
    aggregate = Counter()
    for c in totals.values():
        aggregate.update(c)
    return dict(by_phase=totals,all=aggregate,
                delays_ns={k:distribution(v) for k,v in elapsed.items()},
                early={k:bounds(v) for k,v in cells.items()})


def audit(folder):
    pinned(folder)
    by_version = defaultdict(list)
    with closing(sqlite3.connect(folder.joinpath('result.sqlite').as_uri()+'?mode=ro&immutable=1',
                                 uri=True)) as db:
        check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'database integrity')
        frozen = freeze(folder,db)
        for record,label in zip(frozen,labels(db,folder),strict=True):
            by_version[record[2].version].append((record,*verify(record,label)))
        check(not label[-1] and not label[-2], 'unmatched events')
    check(set(by_version)=={1,2},'version count')
    pinned(folder)
    return {f'v{v}':summarize(rows) for v,rows in by_version.items()}


def main():
    check(sys.argv[1:] in ([],['--write']), 'usage: intake156.py [--write]')
    result = dict(archive_index_sha256=PINS,budget_ns=AGE,
                  nodes={name:audit(TRIAL/name) for name in PINS})
    path = BASE/'intake156.json'
    if sys.argv[1:]:
        with path.open('xb') as f:
            f.write(wire(result))
    check(wire(json.loads(path.read_bytes()))==wire(result),'audit mismatch')
    print(sha256(wire(result)).hexdigest())


if __name__=='__main__':
    main()
