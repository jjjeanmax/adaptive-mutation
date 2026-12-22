"""Audit the immutable collection and compute per-worker and paired endpoints."""
from collections import Counter, defaultdict
from contextlib import closing
from hashlib import sha256
from itertools import product
import json
from statistics import median
import sqlite3
import sys

from adapter import AGE, BASE, FAULTS, MODES, PHASES, at_use, estimate, wire
from transfer import pins
from source_history import collected_sources


INDEX = {
    'observed': ('bcf8750edabe5d14b737e611ac43911c669006fb36ca34238a7567f7cedb13e8',
                 '6a64c251354df3c4aab6416a9f931b3d5532b5376f4b98cf9aadf1d5ebd8f7c7'),
    'observed_mtd': ('60fd346a249782b280b620a4777cc48569906f18a13d721125cc58b2df2ee9a1',
                     '6083891c1f7187c888a1b3470d5d34aad04eeda0920d8eadc106d51b2a3d1bae'),
}
ALL = list(PHASES)


def check(test, why):
    if not test:
        raise ValueError(why)


def archive(root):
    schedule_hash, index_hash = INDEX[root.name]
    data = (root/'index.json').read_bytes()
    check(sha256(data).hexdigest()==index_hash, 'index')
    index = json.loads(data)
    check(set(index)=={'schedule.json','code.json','reference.jsonl','issued.jsonl',
                       'received.jsonl','result.sqlite'}, 'files')
    for n,h in index.items():
        check(sha256((root/n).read_bytes()).hexdigest()==h,n)
    check(index['schedule.json']==schedule_hash,'scheduled order')
    code = json.loads((root/'code.json').read_bytes())
    files = collected_sources(pins())
    check({'measure.py','adapter.py','transfer.py','PLAN.md','enrolled.py',
           'workflow_phase_review/task_checkpoint.py'} <= set(code), 'code list')
    for n,h in code.items():
        check(sha256(files[n]).hexdigest()==h,n)
    schedule = json.loads((root/'schedule.json').read_bytes())
    expected = list(product(range(2),range(2),range(2),FAULTS,MODES))*5
    check(Counter(tuple(s[1:]) for s in schedule)==Counter(expected), 'design')
    for i in range(320):
        a,b = schedule[2*i:2*i+2]
        check(a[0]==i and a[:-1]==b[:-1] and {a[-1],b[-1]}==set(MODES), 'unpaired')
    def lines(name):
        return [json.loads(l) for l in (root/(name+'.jsonl')).read_bytes().splitlines()]
    rows = list(zip(schedule,lines('issued'),lines('reference'),lines('received'),strict=True))
    with closing(sqlite3.connect((root/'result.sqlite').as_uri()+'?mode=ro', uri=True)) as db:
        check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'integrity')
        check(db.execute('SELECT k,v FROM pages').fetchall()==[('alpha','first')], 'pages')
        owners = {k:v for k,*v in db.execute('SELECT task,sid,cell,stamp FROM owner')}
        results = {k:v for k,*v in db.execute('SELECT tx,arg,dest,found,saved,begin FROM effects')}
    check(len(owners)==len(results)==1280, 'coverage')
    return rows, owners, results


def validate(plan, row, ref, heard, owners, effects):
    block,a,b,first,fault,mode = plan
    p,tick = row['prefix'],row['tick']
    sid = p['session']
    scope = ['node',sid,p['epoch'],'resource','monotonic']
    jobs = ref['jobs']
    check(sid==ref['session']==heard['session'] and [j['operand'] for j in jobs]==[a,b], 'session')
    ids = {j['tx'] for j in jobs}
    receipts = heard['receipts']
    check(len(ids)==2 and ids==set(p['work'])==set(receipts)==set(row['results'])==set(row['issued'])
          and {j['task'] for j in jobs}==set(p['ledger']), 'coverage')
    seq = p['entries']
    check([e['source'] for e in seq]==list('DRKDRK')+['wire']*4
          and [e['step'] for e in seq[6:]]==['read']*2+['use']*2, 'streams')
    check(all(e['scope']==scope and p['approved'] < e['at'] < tick for e in seq)
          and all(x['at'] < y['at'] for x,y in zip(seq,seq[1:])), 'prefix timing')
    reg = {(e['source'],e['task']):e for e in seq[:6]}
    msgs = {(e['tx'],e['step']):e for e in seq[6:]}
    check(len(reg)==6 and len(msgs)==4 and seq[1]['key']!=seq[4]['key'], 'senders')
    trials = []
    for i,j in enumerate(jobs):
        peer = jobs[1-i]
        task,tx = j['task'],j['tx']
        w,record,ack = p['work'][tx],p['ledger'][task],receipts[tx]
        auth = owners[task]
        check(auth==[sid,j['cell'],p['approved']] and j['requested']==jobs[first]['cell']
              and j['redirect']==(jobs[1-first]['cell'] if fault=='late' else None), 'reference')
        for k in ('order','ownership'):
            if fault=='no_'+k:
                check(record[k] is None,'loss')
            else:
                x = record[k]
                target = peer['cell'] if fault in ('bad_'+k,'both') else j['cell']
                check(x==dict(session=sid,epoch=p['epoch'],task=task,root=record['root'],
                              cell=target,issued=auth[2],available=x['available'])
                      and auth[2]<=x['available']<=record['sent'], 'scope record')
        d,r,k = reg['D',task],reg['R',task],reg['K',peer['task'] if fault=='registry' else task]
        read,use = msgs[tx,'read'],msgs[tx,'use']
        check(d['key']==tx and r['key']==k['key']==read['instance']==use['instance']
              and (ack['tx'],ack['task'])==(tx,task), 'binding')
        check(auth[2]<=record['sent']<=d['at']<r['at']<k['at']<=record['started']
              <=ack['started']<=read['at']<w['returned']<=ack['announced']
              <=use['at']==w['at']<tick, 'prefix clock')
        arg = ('alpha','first')[j['operand']]
        check(w['page']==['alpha','first'] and w['arg']==arg
              and w['target']==j['requested'], 'requested use')
        answer = row['results'][tx]
        check(estimate(p,tx,tick,AGE)==answer, 'replay')
        check(ack['digest']==sha256(wire(answer)).hexdigest(), 'received')
        issued = row['issued'][tx]
        stamps = [issued, tick, *[ack[f] for f in ('started','announced','wait','cut',
                                                   'begin','done','accepted')]]
        check(all(type(t) is int and t>=0 for t in stamps), 'integer clocks')
        check(tick<=issued<=ack['accepted'] and ack['announced']<=ack['wait']
              <=ack['cut']<=ack['begin']<ack['done'], 'receipt timing')
        present = ack['present']
        check(type(present) is bool and
              (ack['wait']<=ack['accepted']<=ack['cut'] if present else
               ack['done']<=ack['accepted']), 'poll')
        operand,dest,hit,value,begin = effects[tx]
        check(operand==arg and dest==(j['redirect'] or w['target']) and begin==ack['begin']
              and hit==('alpha' if operand=='alpha' else None) and value==(hit or arg), 'database')
        truth = 'q0' if dest==auth[1] else ('q3' if hit else 'q5')
        identity = (sid,p['epoch'],task,tx,operand,dest)
        start = ack['started']
        deadline = start+AGE
        ready = ack['accepted']
        final = at_use(answer,identity,ready,ack['cut'],deadline) if present else ALL
        check(final==ack['phases'], 'call-site result')
        live = (present and ready<begin<deadline and answer['expires'] is not None
                and begin<answer['expires'])
        usable = final if live else ALL
        comparisons = {v:estimate(p,tx,tick,AGE,profile=v)['phases'] for v in ('operation','order')}
        comparisons['joint'] = answer['phases']
        comparisons['received'] = answer['phases'] if live else ALL
        comparisons['use'] = usable
        trials.append(dict(block=block,slot=i,mode=mode,condition=fault,truth=truth,same=a==b,
                           choices=comparisons,reason=answer['reason'],present=present,
                           before=issued<begin,within=ready<deadline,live=live,
                           stale=present and final!=ALL and not live,done=ack['done']<deadline,
                           delay=dict(wait=ack['cut']-ack['wait'],begin=begin-start,
                                      done=ack['done']-start,accepted=ready-start)))
    return trials


def distribution(vals):
    xs = sorted(vals)
    return dict(n=len(xs),median_ns=median(xs),p95_ns=xs[(95*len(xs)-1)//100],max_ns=xs[-1])


def summarize(items):
    def score(sub):
        tally = Counter(n=len(sub),issued_before=0,present=0,in_budget=0,live=0,
                        expired_at_call=0,routine=0,routine_done=0,done=0)
        choices = defaultdict(lambda: Counter(right=0,excluded=0,ambiguous=0,single=0))
        for t in sub:
            q = t['truth']
            tally.update(issued_before=int(t['before']),present=int(t['present']),
                         in_budget=int(t['within']),live=int(t['live']),done=int(t['done']),
                         expired_at_call=int(t['stale']),routine=int(q=='q0'),
                         routine_done=int(q=='q0' and t['done']))
            for name,ph in t['choices'].items():
                choices[name].update(right=int(ph==[q]),excluded=int(q not in ph),
                                     ambiguous=int(len(ph)>1),single=int(len(ph)==1))
        return dict(counts=tally,choices=dict(choices),reasons=Counter(t['reason'] for t in sub))
    def groups(rows,key):
        groups = defaultdict(list)
        for t in rows:
            groups[t[key]].append(t)
        return {key:score(val) for key,val in groups.items()}
    keys = ('wait','begin','done','accepted')
    report = {}
    pair = defaultdict(dict)
    for mode in MODES:
        sub = [t for t in items if t['mode']==mode]
        check(len(sub)==640,'mode size')
        for t in sub:
            pair[t['block'],t['slot']][mode] = t
        report[mode] = dict(total=score(sub),phase=groups(sub,'truth'),
                            condition=groups(sub,'condition'),
                            same=score([t for t in sub if t['same']]),
                            same_phase=groups([t for t in sub if t['same']],'truth'),
                            latency={k:distribution(t['delay'][k] for t in sub) for k in keys})
    check(len(pair)==640 and all(set(x)==set(MODES) and x['passive']['truth']==x['checkpoint']['truth']
                                 for x in pair.values()),'paired truth')
    report['change'] = {k:distribution(x['checkpoint']['delay'][k]-x['passive']['delay'][k]
                                      for x in pair.values()) for k in keys}
    report['routine_pairs'] = Counter(''.join(str(int(x[m]['done'])) for m in MODES)
                                      for x in pair.values() if x['passive']['truth']=='q0')
    return report


def audit(folder):
    rows,owners,effects = archive(folder)
    seen,items = set(),[]
    for entry in rows:
        sid = entry[2]['session']
        check(sid not in seen,'session reuse')
        seen.add(sid)
        items.extend(validate(*entry,owners,effects))
        for j in entry[2]['jobs']:
            del owners[j['task']], effects[j['tx']]
    check(not owners and not effects,'unmatched results')
    return summarize(items)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']),'usage')
    data = {n:audit(BASE/n) for n in INDEX}
    path = BASE/'results.json'
    if sys.argv[1:]:
        with path.open('xb') as f:
            f.write(wire(data))
    check(data==json.loads(path.read_bytes()),'stored summary')
    for node,v in data.items():
        print(node,v['routine_pairs'],v['change'])
        for m in MODES:
            print(m,v[m]['total'])
