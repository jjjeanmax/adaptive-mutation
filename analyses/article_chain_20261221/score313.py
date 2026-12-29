"""Pair call predictions with retrospective task labels only after code capture."""
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import random
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture313 as c
from capture313 import x,p,check
import capture308 as old
from score308 import add, first, enough

ARMS = ('base', *p.ARMS, 'cautious')


def archive(part,mode):
    path = old.path(part,mode)
    pins = json.loads((p.HERE/'pins308.json').read_bytes())
    for f in [*(p.HERE/n for n in old.FILES),path]:
        check(pins[f.name]==x.sha(f))
    data = path.read_bytes()
    return data[:32],old.FMT.iter_unpack(zlib.decompress(data[32:]))


def original(r,mode,stream,digest):
    end = 0
    results = {}
    for e,j in x.queries(r,mode):
        digest.update(old.WIRE.pack(*e))
        duration,u,_,confidence,_ = next(stream)
        end = max(end,e[0])+duration
        if j is not None:
            results[j] = u,confidence,end
    return results


def start_rows(root,part):
    offsets = random.Random(30601)
    for src in x.records(root,part):
        labels,_,idx = x.v.truth(src)
        pairs = x.v.matches(src,labels,idx)
        yield p.prepare(src,offsets.randrange(10)),pairs


def compare(counter,before,after,q):
    counter['n'] += 1
    counter['gained'] += before!=q and after==q
    counter['lost'] += before==q and after!=q
    counter['new_error'] += before in (q,6) and after not in (q,6)
    counter['fixed_error'] += before not in (q,6) and after in (q,6)


def evaluate(rows,part,mode):
    file,path = c.paths(part,mode)
    data = file.read_bytes()
    pins = json.loads((p.HERE/'pins313.json').read_bytes())
    check(pins[file.name]==x.sha(file) and data[:32]==c.digest_inputs())
    raw = zlib.decompress(data[64:])
    old_digest, stream = archive(part,mode)
    digest, source = sha256(),sha256()
    pos = 0
    totals, cells, onset, overlap, errors, changes, reliability, byphase = (
        defaultdict(Counter) for _ in range(8))
    lags, meta = [],Counter()
    for r,pairs in rows:
        digest.update(b'new')
        baseline = original(r,mode,stream,source)
        meta.update(sessions=1,missing=r['missing'],extra=sum(not e[-1] for e in r['replies']))
        agent = r['slots'].get('agent')
        edges = [x.v.clock(t['time_s']) for t in r['truth']]
        phase = [t['state'] for t in r['truth']]
        stop = r['stop']*x.UNIT
        end = 0
        hits, seq = {},defaultdict(list)
        for e,j in p.wire(r,mode):
            digest.update(c.WIRE.pack(*e))
            duration, = c.LATENCY.unpack_from(raw,pos)
            pos += c.LATENCY.size
            t = e[0]
            check(duration>0)
            end = max(t,end)+duration
            if j is None:
                meta['returns'] += 1
                meta['extra_visible'] += not e[5]
                continue
            lags.append(end-t)
            rec = c.REGISTER.unpack_from(raw,pos)
            pos += c.REGISTER.size
            base,prob,arrived = baseline.pop(j)
            s,a,m,f,st,lost,q,idx,http,key = r['calls'][j]
            check((t,e[2],e[3])==(s,a,m))
            when = t*x.UNIT
            h = bisect_right(edges,when)-1
            check(h>=0 and q==(phase[h] if a==agent else 0))
            strict = t<http and (a!=agent or idx==h)
            limit = min(stop,(t+x.DUE)*x.UNIT,http*x.UNIT)
            if a==agent and h+1<len(edges):
                limit = min(limit,edges[h+1])
            codes = (base,*rec[:4],6 if rec[1]==1 and rec[9]<2 else rec[1])
            conf = (prob,*rec[4:8],rec[5])
            for i,name in enumerate(ARMS):
                code = codes[i]
                check(0<=code<=6 and 0<=conf[i]<=10000)
                if i<5:
                    check((code==6)==(conf[i]<8564))
                finished = (arrived if i==0 else end)*x.UNIT
                valid = strict and finished<limit
                kept = code if valid else 6
                add(totals[name+'/raw'],code,q)
                add(totals[name],kept,q)
                add(byphase[f'{name}/{q}'],kept,q)
                add(cells[f'{name}/{r["profile"]}/{q}'],kept,q)
                if kept!=6:
                    b = reliability[name]
                    b['n'] += 1
                    b['ok'] += kept==q
                    b['confidence_1e4'] += conf[i]
                    b['sq_1e8'] += (conf[i]-int(kept==q)*10000)**2
                hits[name,key] = kept==q
                if a==agent and idx>0 and edges[idx]<stop:
                    timely = valid and edges[idx]<when and finished<edges[idx]+x.DUE*x.UNIT
                    seq[name,idx].append((code,timely))
            compare(changes['extra/'+str(q)],codes[1],codes[2],q)
            compare(changes['new/'+str(q)],codes[0],codes[2],q)
        check(not baseline)
        for name in ARMS:
            for tag,links in pairs.items():
                b = overlap[name+'/'+tag]
                b['n'] += len(links)
                b['ok'] += sum(hits[name,i] and hits[name,j] for i,j in links)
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
                    if s and seq['joined',h] and name=='all':
                        compare(changes['onset/extra'],seq['joined',h][0][0],s[0][0],1)
            entered |= q==1
    check(pos==len(raw) and digest.digest()==data[32:64])
    check(next(stream,None) is None and source.digest()==old_digest)
    ref = json.loads(old.path(part,mode).with_suffix('.json').read_bytes())
    for n,key in (('base','open/call'),('base/raw','open/call/raw')):
        check(totals[n]==ref['totals'][key])
    for q in range(6):
        base = ref['onset']['open/call/all/'+str(q)]
        check(all(base[k]==v for k,v in onset['base/'+str(q)].items()))
    check(reliability['base']==ref['reliability']['open/call'])
    passed = Counter()
    for key,v in cells.items():
        passed[key.split('/')[0]] += enough(v)
    lags.sort()
    result = dict(meta=meta,totals=totals,phase=byphase,cells=cells,passed=passed,
                  onset=onset,pairs=overlap,errors=errors,changes=changes,reliability=reliability,
                  end_ns=[lags[(len(lags)*q-1)//100] for q in (50,95,100)])
    x.save(path,result)
    print(part,mode,dict(passed),[onset[n+'/1']['first'] for n in ARMS],flush=True)


if __name__=='__main__':
    for part in ('test','r06'):
        rows = list(start_rows(Path(sys.argv[1]),part))
        for mode in x.MODES:
            evaluate(rows,part,mode)
