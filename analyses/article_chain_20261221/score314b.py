"""Evaluate the frozen models. Keep simulated service times out of test scoring."""
from collections import Counter, defaultdict
from bisect import bisect_right
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture314 as b
from phase_previous_action import PreviousAction
ARMS=('order','q5','symmetric','strict')
from capture313c import x,p,c,check
import controls313 as local
import score313 as a
from score313 import add, first, enough


def archive(rows,part,mode):
    file = b.name(part,mode)
    pins = json.loads((p.HERE/'pins314.json').read_bytes())
    check(pins[file.name]==x.sha(file))
    data = file.read_bytes()
    check(data[:32]==b.digest())
    raw = zlib.decompress(data[64:])
    db = json.loads((p.HERE/'pins313.json').read_bytes())
    path,_ = c.paths(part,mode)
    check(x.sha(path)==db[path.name])
    previous = zlib.decompress(path.read_bytes()[64:])
    old_digest, stream = a.archive(part,mode)
    digest, source = sha256(),sha256()
    pos = u = 0
    cells, onset, change, totals, errors, pairs, confidence, phases = (
        defaultdict(Counter) for _ in range(8))
    lags = []
    breakdown = defaultdict(Counter)
    versions = defaultdict(Counter)
    changed = defaultdict(Counter)
    affected = Counter()
    for r,links in rows:
        digest.update(b'new')
        baseline = a.original(r,mode,stream,source)
        agent = r['slots'].get('agent')
        edges = [x.v.clock(t['time_s']) for t in r['truth']]
        phase = [t['state'] for t in r['truth']]
        stop = r['stop']*x.UNIT
        end = 0
        history = [p.ReceiptHistory(),p.ReceiptHistory()]
        state = [PreviousAction(),PreviousAction()]
        focus = set()
        hits, seq = {},defaultdict(list)
        for e,j in p.wire(r,mode):
            digest.update(c.WIRE.pack(*e))
            duration, = c.LATENCY.unpack_from(raw,pos)
            pos += c.LATENCY.size
            u += c.LATENCY.size
            t = e[0]
            end = max(t,end)+duration
            if j is None:
                history[e[2]].returned(t,e[3],e[4])
                state[e[2]].returned(t,e[3],e[4],bound=True)
                continue
            v = history[e[2]].enter(t,e[3],retain=bool(e[4]))
            depth = v[4] if v else 0
            lags.append(end-t)
            rec = b.PAIR.unpack_from(raw,pos)
            pos += b.PAIR.size
            saved = rec[2]
            decisions = state[e[2]].enter(t,e[3],saved,retain=bool(e[4]),bound=True)
            u += c.REGISTER.size
            base = baseline.pop(j)[0]
            s,slot,m,f,st,lost,q,idx,http,key = r['calls'][j]
            when = t*x.UNIT
            i = bisect_right(edges,when)-1
            check(i>=0 and q==(phase[i] if slot==agent else 0))
            strict = t<http and (slot!=agent or idx==i)
            limit = min(stop,(t+x.DUE)*x.UNIT,http*x.UNIT)
            if slot==agent and i+1<len(edges):
                limit = min(limit,edges[i+1])
            finished = end*x.UNIT
            valid = strict and finished<limit
            for name,code in zip(ARMS,decisions,strict=True):
                conf=rec[6]
                check(code<=6 and conf<=10000 and (saved==6)==(conf<8564))
                kept = code if valid else 6
                add(totals[name+'/raw'],code,q)
                add(totals[name],kept,q)
                add(cells[f'{name}/{r["profile"]}/{q}'],kept,q)
                add(phases[f'{name}/{q}'],kept,q)
                a.compare(change[f'{name}/{q}'],saved,code,q)
                if code!=saved and valid:
                    changed[name][f'{saved}/{code}/{q}'] += 1
                    focus.add(name)
                if kept!=6 and code==saved:
                    confidence[name].update(n=1,correct=code==q,confidence_1e4=conf,
                        sq_1e8=(conf-int(code==q)*10000)**2)
                hits[name,key] = kept==q
                level = 'above' if depth>51 else 'within'
                add(breakdown[f'{name}/{r["profile"]}/{q}/{level}'],kept,q)
                if kept not in (q,6):
                    versions[f'{name}/{r["profile"]}/{q}'][kept] += 1
                if slot==agent and idx>0 and edges[idx]<stop:
                    timely = valid and edges[idx]<when and finished<edges[idx]+x.DUE*x.UNIT
                    seq[name,idx].append((code,timely,base,saved))
        check(not baseline)
        affected.update(focus)
        for name in ARMS:
            for tag,group in links.items():
                y = pairs[name+'/'+tag]
                y['n'] += len(group)
                y['ok'] += sum(hits[name,i] and hits[name,j] for i,j in group)
        entered = False
        for h,t in enumerate(edges):
            if h==0 or t>=stop:
                continue
            q = phase[h]
            for name in ARMS:
                s = [v[:2] for v in seq[name,h]]
                first(onset[f'{name}/{q}'],s,q)
                if q==1:
                    group = 'first' if not entered else 'repeat' if phase[h-1]==0 else 'active'
                    first(onset[name+'/'+group],s,q)
                    if s:
                        code,_,base,saved = seq[name,h][0]
                        a.compare(change[name+'/first'],saved,code,q)
                        first(errors[f'{name}/from{base}'],s,1)
                        if base not in (1,6):
                            first(errors[name+'/wrong'],s,1)
            entered |= q==1
    check(pos==len(raw) and u==len(previous) and digest.digest()==data[32:64])
    check(next(stream,None) is None and source.digest()==old_digest)
    passed = Counter()
    for key,v in cells.items():
        passed[key.split('/')[0]] += enough(v)
    print(part,mode,[(n,onset[n+'/1']['first'],totals[n]['wrong']) for n in ARMS],flush=True)
    ref = json.loads((p.HERE/'score314.json').read_bytes())[part+'_'+mode]
    for key,rows in [('onset',onset),('totals',totals),('pairs',pairs),('cells',cells)]:
        for tag,num in rows.items():
            if tag.split('/')[0]=='order':
                check(ref[key][tag]==num)
    lags.sort()
    return dict(passed=passed,totals=totals,changes=change,cells=cells,onset=onset,
                by_depth=breakdown,excluded=versions,changed=changed,affected=affected,
                errors=errors,pairs=pairs,confidence=confidence,phases=phases,
                end_ns=[lags[(len(lags)*q-1)//100] for q in (50,95,100)])


def controls():
    model = b.models()[2]
    result = defaultdict(lambda:defaultdict(Counter))
    data = []
    for n in ('routine308.json','routine308b.json','records312.json'):
        data.extend(local.legacy(n))
    for n in ('routine313','routine313b','routine313c','routine314'):
        doc = json.loads((p.HERE/(n+'.json')).read_bytes())
        data.extend((n+'/'+g,m,w) for g,m,w in local.current(doc)
                    if n!='routine314' or m=='complete')
    original = json.loads((p.HERE/'score314.json').read_bytes())['controls']
    for group,obs,calls in data:
        lane = b.train.OrderedHistory()
        action = PreviousAction()
        for i,row in enumerate(calls):
            t,m = row['start'],row['method']
            if row['extra'] and obs=='dropped':
                continue
            if not (row['extra'] and obs=='unknown'):
                pred = model.predict(lane.enter(t,m))[0]
                out = action.enter(t,m,pred,retain=True,bound=True)
            if i<len(calls)-1:
                lane.returned(row['finish'],t,row['status'])
                action.returned(row['finish'],t,row['status'],bound=True)
        for k in {group+'/'+obs,group.split('/')[0]+'/'+obs}:
            for name,code in zip(ARMS,out,strict=True):
                add(result[k][name],code,0)
    for k,item in result.items():
        check(all(original[k]['order'][f]==v for f,v in item['order'].items()))
    return result


if __name__=='__main__':
    docs = {}
    for part in ('test','r06'):
        rows = list(a.start_rows(Path(sys.argv[1]),part))
        for mode in x.MODES:
            docs[part+'_'+mode] = archive(rows,part,mode)
    docs['controls'] = controls()
    files = ('score314b.py','PLAN314B.md','controls313.py','pins313.json','pins314.json',
             'score314.json','score314.py','score313.py','capture314.py','routine314.json',
             '../../experiments/article2-attack-state-lab-v02/phase_previous_action.py')
    docs['pins'] = {k:x.sha(p.HERE/k) for k in files}
    x.save(p.HERE/'score314b.json',docs)
