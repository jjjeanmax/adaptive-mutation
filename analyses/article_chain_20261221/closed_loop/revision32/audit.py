"""Reconcile paired uses of a shared service response with the committed product."""
from collections import Counter
from contextlib import closing
from hashlib import sha256
from itertools import product
import json
from statistics import median
import sqlite3

from adapter import AGE, BASE, FAULTS, PHASES, RULES, coordinate, estimate, consume, update, wire
from transfer import pins
from source_history import collected_sources


INDEX = {
    'observed': ('d3caeade86ff5d454cd668f91ca7e69a1a72b049c6c1ee0a10b8ae04d5fc0579',
                       'a0a80d3f9408cfe30d63028434c99c678d3bdc0474f96545217ffc78275f8a33'),
    'observed_mtd': ('8339c4c29ddf30ba835a6c424e47fe5f228cce04cf01d5f3fb62d05581633927',
                       '0af8156ef96b7bb0c74f68de9b59604756a0add16940a5a63c528ae89c86e0f6'),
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
           'workflow_phase_review/task_field_trace.py','workflow_phase_review/task_bound_product.py'} <= set(code), 'source list')
    check(set(code)<=set(files),'source archive')
    for n,h in code.items():
        check(sha256(files[n]).hexdigest()==h,n)
    schedule = json.loads((root/'schedule.json').read_bytes())
    expected = [[s,f,e,k,u,[a,b],[c,d]] for s,f,e,k,u,a,b,c,d in
                product(range(1,6),FAULTS,*(range(2) for _ in range(7)))]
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
    check(len(service)==2560 and len(plans)==len(products)==5120 and len(orders)==15360,'tables')
    return rows,service,plans,orders,products


def verify(spec,log,ref,acks,service,plans,orders,products,seen):
    step,fault,equal,critical,revise,*pair = spec
    info = log['info']
    sid,begin = info['sid'],info['begin']
    reply = info['reply']
    check(wire(reply)==service[sid],'service')
    check((reply['field'],reply['src'])==[None,('items','outside'),('access','inside'),
            ('content','inside'),('channel','peer'),('content','inside')][step],'operation')
    cells = reply['cells']
    width = 2 if step in (3,5) else 1
    check(len(cells)==width*2 and (cells[:width]==cells[width:])==equal,'input')
    check(len(acks)==len(info['rows'])==len(ref['usage'])==len(ref['cells'])==2,'tasks')
    ids = [sid,info['epoch'],*ref['cells']]
    frames = {'initial':info,'final':update(info,log['changes'],log['cut'],log['initial']['issued'])}
    for phase,frame in frames.items():
        note = log[phase]
        check(begin<frame['cut']<note['tick']<note['issued'] and
              wire(estimate(frame,note['tick'],AGE))==wire(note['answers']),'replay')
    check(max(a['initial']['applied'] for a in acks)<ref['released']<min(a['revised'] for a in acks),
          'initial decision must precede revision')
    read_times = []
    result = []
    for i,((grant,choice),row,ack) in enumerate(zip(pair,info['rows'],acks)):
        task,tx = row['task'],row['tx']
        ids.extend([task,tx,row['actor']])
        identity = coordinate(info,row)
        check(task==info['tasks'][i] and row['echo']==identity and tx==ack['tx'] and
              plans[task]==[tx,grant,choice,begin],'assignment')
        check(begin<row['sent']<row['ready']<row['delivered']<row['drafted'],'dispatch')
        for k in ('order','recipient','mandate'):
            record = orders[tx,k]
            wrong = fault=='common' or (fault=='mandate' and k=='mandate') or (
                    fault=='derived' and k!='mandate')
            check(begin<=record['issued']<row['sent'] and
                  record==dict(id=identity,source=k,issued=record['issued'],slot=grant^int(wrong),
                               end=begin+AGE),'sealed order')
            check(row['tested']<=row[k]['seen']<info['cut'] and
                  row[k]==dict(record,seen=row[k]['seen']),'order copy')
        entry = dict(fault=fault,step=step,sid=sid,equal=equal,critical=critical,revise=revise)
        def value(x):
            return dict(reply['directory'])[x] if step==3 else x
        for num,(name,frame) in enumerate(frames.items(),1):
            obs = frame['rows'][i]
            note,rec = log[name],ack[name]
            which = choice if num==1 else choice^revise
            idx = which*width+int(step==5)
            entry['original' if num==1 else 'role'] = 'q'+str(0 if which==grant else step)
            check(obs['echo']==identity and ref['usage'][i][num-1]==[idx,cells[idx]],'operand')
            expected = value(cells[idx])
            check(obs['draft']==obs['reset']==expected and len(obs['probes'])==len(cells),'original')
            check(obs['probes'].count(None)==1 and (obs['probes'][idx] is None)==critical,'loss')
            for j,z in enumerate(obs['probes']):
                if z is not None:
                    check(z==(value(reply['replace'][idx]) if j==idx else expected),'probe')
            check((row['delivered'] if num==1 else ack['revised'])<obs['drafted']<obs['tested']<frame['cut']
                  and note['issued']<rec['got']<=rec['checked']<=rec['applied']<ack['written'],'time')
            packet = dict(id=identity,round=num,tick=note['tick'],issued=note['issued'],
                          answers=note['answers'][i])
            check(sha256(wire(packet)).hexdigest()==rec['sha'] and
                  consume(packet,identity,num,begin,rec['checked'],AGE)==rec['answers'],'receipt')
            entry[name] = consume(packet,identity,num,begin,rec['applied'],AGE)
            entry[name+'_ns'] = rec['applied']-begin
        s,dest,slot,data,stamp = products[tx]
        read_times.append(stamp)
        check((s,dest,slot,data)==(sid,ref['cells'][i],i,wire(expected)),'product')
        result.append(entry)
    check(read_times[0]==read_times[1]>max(a['written'] for a in acks),'readback time')
    check(len(set(ids))==len(ids) and not seen.intersection(ids),'repeated id')
    seen.update(ids)
    return result


def collect(folder):
    pairs,*tables = archive(folder)
    seen = set()
    return [v for pair in pairs for v in verify(*pair,*tables,seen)]


def counts(rows,rule='agree',phase='final',truth='role'):
    ok = sum(v[phase][rule]==[v[truth]] for v in rows)
    out = sum(v[truth] not in v[phase][rule] for v in rows)
    ambiguous = sum(len(v[phase][rule])>1 for v in rows)
    check(ok+out+ambiguous==len(rows),'unclassified error')
    return len(rows),ok,out,ambiguous


def report(rows):
    for rule in RULES:
        print(rule,counts(rows,rule,'initial','original'),counts(rows,rule,'initial'),counts(rows,rule))
    for k,options in [('role',PHASES),('fault',FAULTS),('revise',[0,1])]:
        for option in options:
            group = [v for v in rows if v[k]==option]
            print(k,option,*(counts(group,r) for r in RULES[2:]),counts(group,'agree','initial'))
    for e,c in product(range(2),repeat=2):
        group = [r for r in rows if (r['equal'],r['critical'])==(e,c)]
        intact = [r for r in group if r['fault']=='intact']
        print('equal',e,'critical',c,counts(group),'intact',counts(intact),
              'two correct documents',counts([r for r in group if r['fault'] in ('intact','mandate')],'two'))
    for name in ('initial_ns','final_ns'):
        times = [r[name] for r in rows]
        print(name,median(times),max(times),'late',sum(t>=AGE for t in times))
    print('paired median delta ns',median(r['final_ns']-r['initial_ns'] for r in rows))
    for fault in FAULTS:
        group = [r for r in rows if r['revise'] and r['fault']==fault]
        print('switch',fault,counts(group,'agree','initial'),counts(group))


if __name__=='__main__':
    for node in INDEX:
        print(node)
        report(collect(BASE/node))
