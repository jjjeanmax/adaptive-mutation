"""Verify the sealed acquisition, then join it to the hidden study condition.

No imports from the estimator, its caller or the previous implementation.
"""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
PIN = '8e2f0b837c2408f43354776475dc4ecc6e9e56f59150226fcc9c80851d55c073'
MODES = ('clean', 'lost_notice', 'missing', 'neighbor', 'stale')
PAIRS = ('01','23','02','13','03','12')
CAPS = (4,8,16)
SLA = 250_000_000


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation or log')


def load():
    raw = (HERE / 'records228b.zb64').read_bytes()
    check(sha256(raw).hexdigest() == PIN)
    doc = json.loads(zlib.decompress(b64decode(b''.join(raw.split()), validate=True)))
    paths = [HERE/name for name in ('live228b.py','PLAN228B.md','live225.py')]
    paths += [LAB/(name+'.py') for name in ('phase_request_cell_limit',
              'phase_request_joint_view','phase_request_history','phase_request_tasks')]
    check(doc['pins'] == {p.name:sha256(p.read_bytes()).hexdigest() for p in paths})
    return doc


def column(i):
    return [(v >> (3-int(i))) & 1 for v in range(16)]


def bits(pair):
    return [2*x+y for x,y in zip(*map(column,pair),strict=True)]


def bins(a,b):
    # Build equivalence classes by bit masks on original row ordinals.
    mask = sum(8>>int(i) for i in set(a+b))
    return sorted(sum(1<<j for j in range(16) if j & mask==key)
                  for key in {v & mask for v in range(16)})


def chronological(*ts):
    check(all(type(t) is int and t>0 for t in ts) and list(ts)==sorted(ts))


def outcome(answer, limit, n, q, classroom=True):
    status,cells,mask,why = answer
    if limit is None:
        check(status=='unknown' and cells==0 and mask==63 and why in ('snapshot','disagreement'))
        return
    over = n>limit
    check(status==('over' if over else 'within') and cells==n and why=='joint')
    check(mask==((1<<q if over else 1) if classroom else 63))


def audit(record, ledger):
    job, before, start, req, originals, admitted, update, noticed, rows = record
    f,s,old,new,flip,mode = job
    check(type(before) is bool and len(ledger)==4 and len(rows)==len(originals)==2)
    a, b = PAIRS[f], PAIRS[2+s]
    phase = 3 if s<2 else 5
    if flip:
        a,b = a[::-1], b[::-1]
    expected = bins(a,b)
    n = len(expected)
    check(n==2**len(set(a+b)) and n in CAPS)
    current = [[x[0],2,CAPS[(new+i)%3]] for i,x in enumerate(originals)]
    check(ledger[0][1]==originals and ledger[1][1]==current)
    chronological(start,req,ledger[0][0],admitted,update,ledger[1][0],noticed)
    results, stamps, bindings = [], [], []
    last = noticed
    for i, row in enumerate(rows):
        history, inputs, preliminary, notice, cached, data = row
        binding, received_rows, t0 = history
        call, edition, worker, sink = binding
        scope, query, service = call
        session, task, version = scope
        check(len(session)==len(query[0])==32 and task==str(i) and version==1
              and service==0 and query[1:]==['table',2,'GET']
              and [edition,worker,sink]==['table1','analyst','sink'])
        check(received_rows==bits(a) and len(inputs)==2)
        for field,field_id in zip(inputs,b,strict=True):
            check(field[:3]==[call,edition,column(field_id)])
        chronological(start,t0,inputs[0][-1],inputs[1][-1],req)
        check(originals[i]==[binding,1,CAPS[old]])
        chronological(admitted,*preliminary[:2],update)
        outcome(preliminary[2],CAPS[old],n,phase)
        notified = (None if mode in ('lost_notice','missing') else
                    originals[i] if mode=='stale' else current[i])
        check(notice==notified)
        if notice is None:
            check(cached is None)
        else:
            chronological(last,*cached[:2])
            last = cached[1]
            outcome(cached[2],notice[2],n,phase)
        token,t,echo,item,received,at,delivery,use,end,size,actual,ans,real,base,ctl = data
        stamp,nonce,source = ledger[2+i]
        check(token==echo==nonce and len(nonce)==32 and source==current[i])
        check(ctl[3:]==[size,actual] and size==len(zlib.compress(bytes(range(256))*16)))
        check(actual==expected and sum(actual)==65535)
        chronological(*ctl[:3])
        chronological(last,t,stamp,received,at,delivery,use,end)
        if before:
            chronological(last,ctl[0],ctl[2],t)
        else:
            chronological(end,ctl[0])
        last = max(end,ctl[2])
        got = {'stale':originals[i],'missing':None,'neighbor':current[1-i]}.get(mode,current[i])
        check(item==got)
        value = got[-1] if got and got[0]==binding else None
        outcome(ans,value,n,phase)
        outcome(real,value,n,phase,False)
        check(base==[1 | 1<<phase, ['index' if phase==3 else 'values'],'classroom'])
        stamps.append([t,nonce,stamp])
        bindings.append(binding)
        truth = n > source[2]
        timely = delivery < use and end-t < SLA
        chosen = cached or preliminary
        results.append(dict(excess=truth,n=n,phase=phase,cap=source[2],
            initial=preliminary[2][0],notice=chosen[2][0],snapshot=ans[0],
            separate='within', direct=ans[2],unrestricted=real[2],previous=base[0],
            timely=timely, ahead=timely and delivery-t < ctl[1]-ctl[0],
            delay=delivery-t, end=end-t, advance=ctl[1]-ctl[0]-(delivery-t),
            added=end-t-(ctl[2]-ctl[0]), full=end-req,
            notice_ok=chosen[1]<use and end-t<SLA,
            tied=(stamp//1_000_000==ledger[1][0]//1_000_000)))
    check(bindings[0][0][0][0]==bindings[1][0][0][0])
    check(stamps[0][0]<stamps[1][0] and stamps[0][2]<stamps[1][2])
    return results, bindings[0][0][0][0], [b[0][1][0] for b in bindings], [x[1] for x in stamps], last


def classes(q,mask,timely):
    return dict(n=1, correct=int(mask==1<<q and timely),
                late=int(mask==1<<q and not timely), excluded=int(not mask&(1<<q)),
                ambiguous=int(bool(mask&(1<<q)) and mask!=1<<q))


def summary(seq):
    vals = sorted(seq)
    n = len(vals)
    return dict(n=n,median2=vals[(n-1)//2]+vals[n//2],
                p95=vals[(95*n-1)//100],low=vals[0],high=vals[-1])


def score(doc):
    records, causes, ledger = doc['records'],doc['causes'],doc['ledger']
    seen, keys, last = set(),set(),0
    cells = defaultdict(Counter)
    dist = defaultdict(list)
    twins = {}
    for rec,label,events in zip(records,causes,ledger,strict=True):
        check(type(label) is int and label in (0,1))
        job = tuple(rec[0])
        mode = job[-1]
        check((job,label) not in seen and rec[2]>last)
        seen.add((job,label))
        rows, session, ids, tokens, last = audit(rec, events)
        for key in [session,*ids,*tokens]:
            check(key not in keys)
            keys.add(key)
        arm = ('deviation','mistake')[label]
        contrasting = rows[0]['excess']!=rows[1]['excess']
        group = cells[mode+'/pairs']
        group.update(n=1,contrast=int(contrasting),control_first=int(rec[1]))
        for method in ('separate','initial','notice','snapshot'):
            pair_ok = True
            for r in rows:
                correct = r[method]==('over' if r['excess'] else 'within')
                certain = r[method]!='unknown'
                on_time = r['timely'] if method=='snapshot' else r['notice_ok']
                cells[mode+'/limit/'+method].update(n=1,over=int(r['excess']),
                        correct=int(on_time and correct),late=int(not on_time and correct),
                        wrong=int(certain and not correct),unknown=int(not certain))
                pair_ok &= correct and on_time
            group[method] += int(pair_ok)
            group[method+'_contrast'] += int(pair_ok and contrasting)
        for i,r in enumerate(rows):
            truth = r['phase'] if not label and r['excess'] else 0
            key = (job,i)
            view = tuple(r[k] for k in ('n','cap','initial','notice','snapshot','direct','previous'))
            if key in twins:
                check(twins.pop(key)==view)
                cells[mode+'/twins'].update(equal=1,opposite=int(r['excess']))
            else:
                twins[key] = view
            row = cells[mode+'/clock']
            row.update(n=1,before_use=int(r['timely']),before_control=int(r['ahead']),
                       tied_ms=int(r['tied']),full_in_budget=int(r['full']<SLA),
                       limit_changed=int(r['cap']!=CAPS[job[2]]))
            for field in ('delay','end','advance','added','full'):
                dist[mode+'/'+field].append(r[field])
            for method in ('previous','direct','unrestricted'):
                # The 225 mask is diagnostic, outside the measured path.
                cells[f'{mode}/{arm}/{method}/q{truth}'].update(
                    classes(truth,r[method],method=='previous' or r['timely']))
            cells[f'{mode}/{arm}/control/q{truth}'].update(classes(truth,r['direct'],r['ahead']))
    check(not twins and len(seen)==4320 and len(keys)==21600)
    check(seen==set(product(product(range(6),range(4),range(3),range(3),range(2),MODES),range(2))))
    return dict(source=PIN, script=sha256(Path(__file__).read_bytes()).hexdigest(),
                corporate=None,groups=dict(cells),
                times_ns={k:summary(v) for k,v in dist.items()})


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    result = score(load())
    path = HERE/'score228b.json'
    if sys.argv[1:]:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            f.write(json.dumps(result,sort_keys=True,separators=(',',':'))+'\n')
    check(result==json.loads(path.read_bytes()))
    print(sha256(path.read_bytes()).hexdigest())
