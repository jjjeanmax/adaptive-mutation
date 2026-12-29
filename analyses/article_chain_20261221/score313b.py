"""Post hoc interaction of an extra response and earlier access denials."""
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import score313 as a
from score313 import c, check, x, p, enough, add, first
from phase_client_recovery import PriorResponses
import controls313 as local

ARMS = ('base','extra','one','two','cautious')


def context(lanes,e):
    t,k,slot,u,v,_ = e
    if k==1:
        lanes[slot].returned(t,u,v)
        return
    return lanes[slot].before(t,retain=bool(v))


def variants(h,b,r,m):
    return [b,h.revise(b,r,m,required=0),h.revise(b,r,m,required=1),
            h.revise(b,r,m),h.revise(b,r,m,cautious=True)]


def archive(rows,part,mode):
    file,path = c.paths(part,mode)
    pins = json.loads((p.HERE/'pins313.json').read_bytes())
    check(pins[file.name]==x.sha(file))
    data = file.read_bytes()
    check(data[:32]==c.digest_inputs())
    raw = zlib.decompress(data[64:])
    old_digest, stream = a.archive(part,mode)
    digest, source = sha256(),sha256()
    pos = 0
    cells, onset, change, totals, errors, pairs = (defaultdict(Counter) for _ in range(6))
    for r,links in rows:
        digest.update(b'new')
        baseline = a.original(r,mode,stream,source)
        agent = r['slots'].get('agent')
        edges = [x.v.clock(t['time_s']) for t in r['truth']]
        phase = [t['state'] for t in r['truth']]
        stop = r['stop']*x.UNIT
        end = 0
        hits, seq = {},defaultdict(list)
        lanes = [PriorResponses(),PriorResponses()]
        for e,j in p.wire(r,mode):
            h = context(lanes,e)
            digest.update(c.WIRE.pack(*e))
            duration, = c.LATENCY.unpack_from(raw,pos)
            pos += c.LATENCY.size
            t = e[0]
            end = max(t,end)+duration
            if j is None:
                continue
            rec = c.REGISTER.unpack_from(raw,pos)
            pos += c.REGISTER.size
            check(min(2,h.depth)==rec[9])
            base,prob,arrived = baseline.pop(j)
            codes = variants(h,base,rec[1],e[3])
            # Nothing below this line contributes to a decision.
            s,slot,m,f,st,lost,q,idx,http,key = r['calls'][j]
            when = t*x.UNIT
            i = bisect_right(edges,when)-1
            check(i>=0 and q==(phase[i] if slot==agent else 0))
            strict = t<http and (slot!=agent or idx==i)
            limit = min(stop,(t+x.DUE)*x.UNIT,http*x.UNIT)
            if slot==agent and i+1<len(edges):
                limit = min(limit,edges[i+1])
            for name,code in zip(ARMS,codes,strict=True):
                # Optimistic shared work, no extra cost for the guard.
                finished = (arrived if code==base else max(arrived,end))*x.UNIT
                valid = strict and finished<limit
                kept = code if valid else 6
                add(totals[name+'/raw'],code,q)
                add(totals[name],kept,q)
                add(cells[f'{name}/{r["profile"]}/{q}'],kept,q)
                a.compare(change[f'{name}/{q}'],base,code,q)
                hits[name,key] = kept==q
                if slot==agent and idx>0 and edges[idx]<stop:
                    timely = valid and edges[idx]<when and finished<edges[idx]+x.DUE*x.UNIT
                    seq[name,idx].append((code,timely))
        check(not baseline)
        for name in ARMS:
            for tag,group in links.items():
                b = pairs[name+'/'+tag]
                b['n'] += len(group)
                b['ok'] += sum(hits[name,i] and hits[name,j] for i,j in group)
        entered = False
        for h,t in enumerate(edges):
            if h==0 or t>=stop:
                continue
            q = phase[h]
            for name in ARMS:
                s = seq[name,h]
                first(onset[f'{name}/{q}'],s,q)
                if q==1:
                    group = 'first' if not entered else 'repeat' if phase[h-1]==0 else 'active'
                    first(onset[name+'/'+group],s,q)
                    if seq['base',h]:
                        b = seq['base',h][0][0]
                        first(errors[f'{name}/from{b}'],s,1)
                        if b not in (1,6):
                            first(errors[name+'/wrong'],s,1)
            entered |= q==1
    check(pos==len(raw) and digest.digest()==data[32:64])
    check(next(stream,None) is None and source.digest()==old_digest)
    ref = json.loads(path.read_bytes())
    for k in ('base','base/raw'):
        check(totals[k]==ref['totals'][k])
    passed = Counter()
    for key,v in cells.items():
        passed[key.split('/')[0]] += enough(v)
    print(part,mode,[(n,onset[n+'/1']['first'],totals[n]['wrong']) for n in ARMS],flush=True)
    return dict(passed=passed,totals=totals,changes=change,cells=cells,onset=onset,
                errors=errors,pairs=pairs)


def controls():
    models = c.load()
    old = c.numeric308.load()[1]
    result = defaultdict(lambda:defaultdict(Counter))
    data = []
    for n in ('routine308.json','routine308b.json','records312.json'):
        data.extend(local.legacy(n))
    for n in ('routine313','routine313b'):
        doc = json.loads((p.HERE/(n+'.json')).read_bytes())
        data.extend((n+'/'+g,m,w) for g,m,w in local.current(doc))
    for group,obs,calls in data:
        lane = PriorResponses()
        for e in calls[:-1]:
            if e['extra'] and obs=='dropped':
                continue
            if not (e['extra'] and obs=='unknown'):
                lane.before(e['start'])
            lane.returned(e['finish'],e['start'],e['status'])
        t = calls[-1]['start']
        h = lane.before(t)
        values = local.read(calls,obs,models,old)
        codes = variants(h,values[0][0],values[2][0],0)
        for k in {group+'/'+obs,group.split('/')[0]+'/'+obs}:
            for name,code in zip(ARMS,codes,strict=True):
                add(result[k][name],code,0)
    return result


if __name__=='__main__':
    docs = {}
    for part in ('test','r06'):
        rows = list(a.start_rows(Path(sys.argv[1]),part))
        for mode in x.MODES:
            docs[part+'_'+mode] = archive(rows,part,mode)
    docs['controls'] = controls()
    files = ('score313b.py','PLAN313B.md','controls313.py','pins313.json',
             'routine313.json','routine313b.json','score313.py')
    docs['pins'] = {k:x.sha(p.HERE/k) for k in files}
    docs['pins']['phase_client_recovery.py'] = x.sha(p.LAB/'phase_client_recovery.py')
    x.save(p.HERE/'score313b.json',docs)
