"""Audit local kernel-object decisions against separate process readback."""
from collections import Counter, defaultdict
from contextlib import closing
from hashlib import sha256
from itertools import product
import json
from statistics import median
import sqlite3
import sys

from adapter import AGE, BASE, FAULTS, STEPS, PHASES, decide, estimate, wire
from transfer import pins
from source_history import collected_sources


INDEX = {
    'observed': ('5b72a84e1a2d8717afd8f94cf8a5de27b48e987ee68aa2eefa4a9aa9761d8a4c',
                 'b05a43592a4b79af2f4704b9f1442f32fd5f36780273ad5d764050d4bc21489f'),
    'observed_mtd': ('33b996ad6168f90e9bc4627322f2df951a2dd75c1cb37ca9bb9aa1a9ef1f854d',
                     'bdb3bb88816bb1c13b3b04246bc3df6865283a578836f5c8f281745b5f4ce54d'),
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
           'workflow_phase_review/task_live_object.py'} <= set(code), 'source list')
    for n,h in code.items():
        check(sha256(files[n]).hexdigest()==h,n)
    schedule = json.loads((root/'schedule.json').read_bytes())
    check(Counter(tuple(s) for s in schedule)==Counter(product(STEPS,STEPS,(0,1),(0,1),FAULTS)),
          'design')
    def lines(name):
        return [json.loads(l) for l in (root/(name+'.jsonl')).read_bytes().splitlines()]
    rows = list(zip(schedule,lines('issued'),lines('reference'),lines('received'),strict=True))
    with closing(sqlite3.connect((root/'result.sqlite').as_uri()+'?mode=ro', uri=True)) as db:
        check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'integrity')
        owners = {k:v for k,*v in db.execute('SELECT task,sid,cell,stamp FROM owner')}
        results = {k:v for k,*v in db.execute('SELECT tx,sid,cell,slot,value,stamp FROM readback')}
    check(len(owners)==len(results)==2400 and len({v[1] for v in owners.values()})==2400, 'coverage')
    return rows,owners,results


def expected(tx,step):
    data = {'list':('outside','items',None,'alpha',['alpha']),
            'right':('inside','access',None,'alpha',[True]),
            'find':('inside','content',None,'alpha',['match','alpha']),
            'zone':('peer','channel',tx,'alpha',['peer',tx,'store']),
            'save':('inside','content',None,'first',['copy','first'])}
    src,field,channel,arg,out = data[step]
    return dict(page=['alpha','first'],arg=arg,source=src,channel=channel,field=field,product=out)


def validate(spec,row,ref,got,owners,readback):
    a,b,x,y,fault = spec
    p,tick = row['prefix'],row['tick']
    sid = p['session']
    scope = ['node',sid,p['epoch'],'resource','monotonic']
    jobs,order = ref['jobs'],ref['launch']
    check(sid==ref['session']==got['session'] and [j['step'] for j in jobs]==[a,b],'session')
    ids = {j['tx'] for j in jobs}
    receipts = got['receipts']
    check(len(ids)==2 and ids==set(p['work'])==set(receipts) and len(order)==2
          and all(set(row[k])==ids for k in ('issued','sent','estimates','decoded','release'))
          and {j['task'] for j in jobs}==set(order)==set(p['ledger']),'coverage')
    seq = p['entries']
    check([e['source'] for e in seq]==list('DRKDRK')+['wire']*4
          and [e['step'] for e in seq[6:]]==['read']*2+['use']*2
          and [e['task'] for e in seq if e['source']=='D']==order,'streams')
    check(all(e['scope']==scope and p['approved'] < e['at'] < tick for e in seq)
          and all(x['at'] < y['at'] for x,y in zip(seq,seq[1:])), 'prefix timing')
    reg = {(e['source'],e['task']):e for e in seq[:6]}
    msgs = {(e['tx'],e['step']):e for e in seq[6:]}
    check(len(reg)==6 and len(msgs)==4 and seq[1]['key']!=seq[4]['key'], 'senders')
    check(max(row['decoded'].values())<min(row['release'].values()),'release before receipt')
    check(len({readback[t][-1] for t in ids})==1,'readback group')
    trials = []
    for i,j in enumerate(jobs):
        peer = jobs[1-i]
        task,tx = j['task'],j['tx']
        w,record,ack = p['work'][tx],p['ledger'][task],receipts[tx]
        auth = owners[task]
        check(auth==[sid,j['cell'],p['approved']] and j['requested']==jobs[i^(x,y)[i]]['cell'],
              'reference')
        clocks = [tick,p['approved'],record['sent'],record['started'],w['at'],w['returned'],
                  readback[tx][-1],*[e['at'] for e in seq],
                  *[row[k][tx] for k in ('issued','sent','decoded','release')],
                  *[ack[f] for f in ('start','prepared','accepted','command','changed',
                                     'checked','computed','begin','done')]]
        check(all(type(t) is int and t>=0 for t in clocks),'integer clocks')
        for k in ('order','ownership'):
            if fault=='missing' and k=='order':
                check(record[k] is None,'loss')
            else:
                view = record[k]
                swapped = fault in ('copies','all_wrong') or (fault=='disagree' and k=='order')
                target = peer['cell'] if swapped else j['cell']
                subject = order[1] if fault=='peer' and k=='order' and task==order[0] else task
                check(view==dict(session=sid,epoch=p['epoch'],task=subject,root=p['ledger'][subject]['root'],
                                 cell=target,issued=auth[2],available=view['available'])
                      and type(view['available']) is int
                      and auth[2]<=view['available']<=record['sent'],'scope record')
        d,r,k = reg['D',task],reg['R',task],reg['K',peer['task'] if fault=='registration' else task]
        read,use = msgs[tx,'read'],msgs[tx,'use']
        check(d['key']==tx and r['key']==k['key']==read['instance']==use['instance']
              and (ack['tx'],ack['task'])==(tx,task), 'binding')
        check(auth[2]<=record['sent']<=d['at']<r['at']<k['at']<=record['started']
              <=ack['start']<=read['at']<w['returned']<=ack['prepared']
              <=use['at']==w['at']<tick, 'prefix clock')
        local = expected(tx,j['step'])
        visible = local if fault!='operation' else expected(tx,'find' if j['step']=='save' else 'save')
        check(wire(local)==wire(ack['local']) and wire(visible)==wire(w['evidence'])
              and w['page']==visible['page'] and w['arg']==visible['arg']
              and w['target']==ack['initial']==j['requested'], 'requested use')
        answer = row['estimates'][tx]
        check(estimate(p,tx,tick,AGE)==answer, 'replay')
        check(ack['digest']==sha256(wire(answer)).hexdigest(), 'received')
        issued,sent,decoded,release = [row[name][tx] for name in ('issued','sent','decoded','release')]
        check(tick<=issued<=sent<=decoded and issued<=ack['accepted']<decoded<release
              <ack['command']<=ack['changed']<=ack['checked']<=ack['computed']<=ack['begin']
              <ack['done']<readback[tx][-1], 'receipt timing')
        check(type(ack['initial_number']) is int and ack['initial_number']==64 and type(ack['final_number']) is int
              and (ack['final_number']==ack['initial_number'])==ack['same_number']
              and ack['same_number'] is (fault!='alias'),'descriptor identity')
        anchor = (None if fault=='no_anchor' else
                  peer['cell'] if fault in ('wrong_anchor','all_wrong') else j['cell'])
        check(ack['anchor']==anchor,'reference channel')
        dest = jobs[i^(x,y)[i]^int(fault=='replace')]['cell']
        session,cell,slot,value,stamp = readback[tx]
        check(session==sid and cell==dest==ack['actual'] and slot==i
              and value==wire(local['product']),'readback')
        truth = 'q0' if cell==auth[1] else dict(list='q1',right='q2',find='q3',zone='q4',save='q5')[j['step']]
        start = ack['start']
        deadline = start+AGE
        prediction = decide(answer,(sid,p['epoch'],task,tx),local,ack['initial'],cell,anchor,
                            ack['accepted'],ack['checked'],deadline)
        check(prediction==ack['result'], 'call-site result')
        current = (ack['computed']<ack['begin']<deadline and answer['expires'] is not None
                   and ack['begin']<answer['expires'])
        early = ack['accepted']<ack['begin'] and ack['accepted']<deadline
        choices = dict(initial=answer['phases'] if early else ALL,
                       veto=prediction['veto'] if current else ALL,live=prediction['live'] if current else ALL)
        trials.append(dict(fault=fault,truth=truth,same=a==b,current=current,early=early,
                           choices=choices,raw=answer['phases'],reason=prediction['reason'],
                           same_number=ack['same_number'],same_object=cell==ack['initial'],
                           done=ack['done']<deadline,delay=dict(issue=issued-start,send_return=sent-start,
                           received=ack['accepted']-start,computed=ack['computed']-start,
                           begin=ack['begin']-start,done=ack['done']-start)))
    for trial in trials:
        trial['routine_count']=sum(t['truth']=='q0' for t in trials)
    return trials


def distribution(vals):
    xs = sorted(vals)
    return dict(n=len(xs),median_ns=median(xs),p95_ns=xs[(95*len(xs)-1)//100],max_ns=xs[-1])


def score(sub):
    tally = Counter(n=len(sub),early=0,current=0,done=0,changed_object=0,changed_number=0)
    choices = defaultdict(lambda: Counter(right=0,excluded=0,ambiguous=0,single=0))
    for t in sub:
        q = t['truth']
        tally.update(early=int(t['early']),current=int(t['current']),done=int(t['done']),
                     changed_number=int(not t['same_number']),changed_object=int(not t['same_object']))
        for name,ph in t['choices'].items():
            choices[name].update(right=int(ph==[q]),excluded=int(q not in ph),
                                 ambiguous=int(len(ph)>1),single=int(len(ph)==1))
    for c in choices.values():
        c['passes'] = 5*c['right']>=4*len(sub) and 20*c['excluded']<=len(sub)
    return dict(counts=tally,choices=dict(choices),reasons=Counter(t['reason'] for t in sub))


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
    def groups(seq,key,split=False):
        result = defaultdict(list)
        for t in seq:
            result[str(t[key])].append(t)
        return {k:dict(score(v),phase=groups(v,'truth')) if split else score(v) for k,v in result.items()}
    latencies = {k:distribution(t['delay'][k] for t in items) for k in items[0]['delay']}
    return dict(overall=score(items),phase=groups(items,'truth'),fault=groups(items,'fault',True),
                same_step=groups(items,'same',True),routine=groups(items,'routine_count',True),
                latency=latencies)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']),'usage')
    data = {n:audit(BASE/n) for n in INDEX}
    path = BASE/'results.json'
    if sys.argv[1:]:
        with path.open('xb') as f:
            f.write(wire(data))
    check(data==json.loads(path.read_bytes()),'stored summary')
    for node,v in data.items():
        print(node,v['overall'],v['latency'])
        for q,r in sorted(v['phase'].items()):
            print(q,r['counts']['n'],r['choices']['live'])
