"""Reconcile paired uses of a shared service response with the committed product."""
from collections import Counter
from contextlib import closing
from hashlib import sha256
from itertools import product
import json
from statistics import median
import sqlite3

from adapter import AGE, BASE, FAULTS, PHASES, RULES, coordinate, predict, accept, wire
from transfer import pins
from source_history import collected_sources


INDEX = {
    'observed': ('e0908e70994a8b235b60e4feca5917cedce2334aa1f14d4cfeab1fa9d9a967db',
                       '74a02bffbba5ca4f37a67499ac6aebed3d5525ddcc66e46401b26603d3649715'),
    'observed_mtd': ('d44d36d8c535d613a9bc7c23b459f8afb6d6b068ee4c0798f0ea5a3a8339fd3a',
                       '4afeab17496e6e7e950bebd3027515f2ca35f07b1fa3c32789f223e9f6805e28'),
}
ALL = list(PHASES)


def check(test, why):
    if not test:
        raise ValueError(why)


def archive(root):
    schedule_hash, index_hash = INDEX[root.name]
    data = (root/'index.json').read_bytes()
    check(sha256(data).hexdigest()==index_hash,'index')
    index = json.loads(data)
    check(set(index)=={'schedule.json','code.json','reference.jsonl','issued.jsonl',
                       'received.jsonl','result.sqlite'}, 'files')
    for n,h in index.items():
        check(sha256((root/n).read_bytes()).hexdigest()==h,n)
    check(index['schedule.json']==schedule_hash,'scheduled order')
    code = json.loads((root/'code.json').read_bytes())
    files = collected_sources(pins())
    check({'measure.py','adapter.py','transfer.py','PLAN.md','enrolled.py',
           'workflow_phase_review/task_field_trace.py'} <= set(code), 'source list')
    check(set(code)<=set(files),'source archive')
    for n,h in code.items():
        check(sha256(files[n]).hexdigest()==h,n)
    schedule = json.loads((root/'schedule.json').read_bytes())
    expected = [[s,f,n,[a,b],[c,d]] for s,f,n,a,b,c,d in
                product(range(1,6),FAULTS,range(4),*(range(2) for _ in range(4)))]
    check(sorted(schedule)==sorted(expected),'design')
    def lines(name):
        return [json.loads(l) for l in (root/(name+'.jsonl')).read_bytes().splitlines()]
    rows = list(zip(schedule,lines('issued'),lines('reference'),lines('received'),strict=True))
    with closing(sqlite3.connect((root/'result.sqlite').as_uri()+'?mode=ro', uri=True)) as db:
        check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'integrity')
        service = dict(db.execute('SELECT * FROM service'))
        plans = {task:row for task,*row in db.execute('SELECT * FROM plan')}
        orders = {(tx,kind):json.loads(doc) for tx,kind,doc in db.execute('SELECT * FROM orders')}
        products = {tx:(sid,dest,slot,value,stamp) for sid,tx,dest,slot,value,stamp in
                    db.execute('SELECT * FROM readback')}
    check(len(service)==2560 and len(plans)==len(products)==5120 and len(orders)==10240,'tables')
    return rows,service,plans,orders,products


def verify(spec,log,ref,acks,service,plans,orders,products,seen):
    step,fault,_,*pair = spec
    info,tick,issued = log['info'],log['tick'],log['issued']
    sid,begin,cut = info['sid'],info['begin'],info['cut']
    reply = info['reply']
    check(wire(reply)==service[sid] and begin<cut<tick<issued,'service or chronology')
    check((reply['field'],reply['src'])==[None,('items','outside'),('access','inside'),
            ('content','inside'),('channel','peer'),('content','inside')][step],'operation')
    cells = reply['cells']
    width = 2 if step in (3,5) else 1
    check(len(cells)==width*2 and (cells[:width]==cells[width:])==(fault=='equal'),'input')
    check(len(acks)==len(info['rows'])==len(ref['usage'])==len(ref['cells'])==2,'tasks')
    ids = [sid,info['epoch'],*ref['cells']]
    replay = predict(info,tick,AGE)
    check(wire(replay)==wire(log['answers']),'replay')
    check(max(a['applied'] for a in acks)<ref['released']<min(a['revised'] for a in acks),'barrier')
    read_times = []
    matched = pair[0][0]!=pair[1][0] and pair[0][1]==pair[1][1]
    result = []
    for i,((grant,choice),row,ack) in enumerate(zip(pair,info['rows'],acks)):
        task,tx = row['task'],row['tx']
        ids.extend([task,tx,row['actor']])
        identity = coordinate(info,row)
        check(task==info['tasks'][i] and row['echo']==identity and tx==ack['tx'] and
              plans[task]==[tx,grant,choice,begin],'assignment')
        ts = [begin,*[row[k] for k in ('sent','ready','delivered','drafted','tested')],
              cut,tick,issued,ack['got'],ack['checked'],ack['applied'],ref['released'],
              ack['revised'],ack['written']]
        check(all(type(x) is int for x in ts) and ts==sorted(ts) and row['tested']<cut
              and cut<tick and tick<issued,'timestamps')
        for k in ('order','recipient'):
            record = orders[tx,k]
            wrong = int(fault=='common' or (fault=='wrong' and k=='order'))
            check(begin<=record['issued']<row['sent'] and
                  record==dict(id=identity,source=k,issued=record['issued'],slot=grant^wrong,
                               end=begin+AGE),'sealed order')
            if fault=='missing' and k=='order':
                check(row[k] is None,'unavailable')
            else:
                j = i^int(fault=='peer' and k=='order')
                actual = orders[info['rows'][j]['tx'],k]
                check(row['drafted']<row[k]['seen']<row['tested'] and
                      row[k]==dict(actual,seen=row[k]['seen']),'order copy')
        # A separate, non-SQL implementation. The operand in the released
        # product is checked against the SQLite callback AND disk readback.
        start = choice*width+int(step==5)
        finish = (choice^int(fault=='switch'))*width+int(step==5)
        def value(x):
            return dict(reply['directory'])[x] if step==3 else x
        check(ref['usage'][i]==[[start,cells[start]],[finish,cells[finish]]],'SQL operands')
        draft,end = value(cells[start]),value(cells[finish])
        check(draft==row['draft']==row['reset'] and len(row['probes'])==len(cells),'original')
        check(row['probes'].count(None)==int(fault=='loss'),'unexpected gap')
        for j,z in enumerate(row['probes']):
            if z is not None:
                check(z==(value(reply['replace'][start]) if j==start else draft),'perturbation')
        s,dest,slot,data,stamp = products[tx]
        read_times.append(stamp)
        check((s,dest,slot,data)==(sid,ref['cells'][i],i,wire(end)),'product')
        packet = dict(id=identity,tick=tick,issued=issued,answers=replay[i])
        check(sha256(wire(packet)).hexdigest()==ack['sha'] and
              accept(packet,identity,begin,ack['checked'],AGE)==ack['answers'],'receipt')
        answers = accept(packet,identity,begin,ack['applied'],AGE)
        result.append(dict(fault=fault,step=step,sid=sid,matched=matched,
                           role='q'+str(0 if finish//width==grant else step),
                           original='q'+str(0 if start//width==grant else step),
                           answers=answers,same=ack['answers']==answers,
                           elapsed=ack['applied']-begin,issued=issued-begin,
                           readback_distinct=value(cells[0+int(step==5)])!=value(cells[width+int(step==5)])))
    check(read_times[0]==read_times[1]>max(a['written'] for a in acks),'readback time')
    check(len(set(ids))==len(ids) and not seen.intersection(ids),'repeated id')
    seen.update(ids)
    return result


def collect(folder):
    pairs,*tables = archive(folder)
    seen = set()
    return [v for pair in pairs for v in verify(*pair,*tables,seen)]


def counts(rows,rule='dual',target='role'):
    ok = sum(v['answers'][rule]==[v[target]] for v in rows)
    out = sum(v[target] not in v['answers'][rule] for v in rows)
    ambiguous = sum(len(v['answers'][rule])>1 for v in rows)
    check(ok+out+ambiguous==len(rows),'unclassified error')
    return len(rows),ok,out,ambiguous


def paired(rows,rule='dual'):
    groups = {}
    for r in rows:
        if r['matched']:
            groups.setdefault(r['sid'],[]).append(r)
    check(all(len(p)==2 and len({v['role'] for v in p})==2 for p in groups.values()),'paired')
    return len(groups),sum(all(v['answers'][rule]==[v['role']] for v in p) for p in groups.values())


def report(rows):
    for rule in RULES:
        print(rule,counts(rows,rule),counts(rows,rule,'original'),paired(rows,rule))
    for k,options in [('role',PHASES),('fault',FAULTS)]:
        for option in options:
            group = [v for v in rows if v[k]==option]
            print(option,*(counts(group,r) for r in RULES),paired(group) if k=='fault' else '')
    distinct = [r for r in rows if r['readback_distinct']]
    print('independently distinguishable',counts(distinct))
    print('elapsed ns',median(r['elapsed'] for r in rows),max(r['elapsed'] for r in rows),
          'late',sum(r['elapsed']>=AGE for r in rows),'issued late',sum(r['issued']>=AGE for r in rows),
          'crossed',sum(not r['same'] for r in rows))


if __name__=='__main__':
    for node in INDEX:
        print(node)
        report(collect(BASE/node))
