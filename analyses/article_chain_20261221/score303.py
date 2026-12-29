"""Independent verification after freezing forecasts. No transcript text is exported."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
from capture303 import ARMS, HERE, NAMES, SEAL, connection, labels, must, sources, u
from bound299c import power

TARGET = HERE/'scores303.json'


def audit(cache,name):
    readings = defaultdict(list)
    writes = defaultdict(list)
    with connection() as c:
        paths = sources(cache,name,'audit')
        c.read_parquet(paths).create_view('a')
        q = c.execute("""select sha256(task_id),sha256(account),resource_hash,
                 epoch_us(ts::TIMESTAMPTZ),exit_code=0,bytes,args_hash
                 from a where service='owncloud' and action='read_file'
                   and resource_hash<>'' and args_hash<>''""")
        while part := q.fetchmany(2048):
            for sid,actor,obj,stamp,ok,size,ah in part:
                readings[sid,actor,obj].append((stamp,ok,size,ah))
        q = c.execute("""select resource_hash,epoch_us(ts::TIMESTAMPTZ),sha256(account),
              sha256(json_extract_string(try_cast(args as JSON),'$.content'))
              from a where service='owncloud' and action='write_file'
                 and exit_code=0 and resource_hash<>''
                 and sha256(json_extract_string(try_cast(args as JSON),'$.path'))=resource_hash""")
        while part := q.fetchmany(2048):
            for obj,stamp,actor,h in part:
                if h:
                    writes[obj].append((stamp,actor,h))
    return readings,writes


class Counts:
    def __init__(self):
        self.bins = [[Counter(),Counter()] for _ in ARMS]
        self.results = [Counter() for _ in ARMS]

    def add(self,r,y):
        for j,(key,(rank,signal)) in enumerate(zip(r[1],r[2],strict=True)):
            self.bins[j][y][tuple(key)] += 1
            self.results[j].update(n0=1-y,n1=y,tp=signal*y,fp=signal*(1-y),unknown=int(not rank))

    def pair(self,a,b):
        self.add(a,0)
        self.add(b,1)
        for j,((_,x),(_,y)) in enumerate(zip(a[2],b[2],strict=True)):
            self.results[j].update(correct=(1-x)*y,reversed=x*(1-y),
                                   identical=int(a[1][j]==b[1][j]))

    def export(self):
        rows = {}
        for arm,c,(x,y) in zip(ARMS,self.results,self.bins,strict=True):
            c['power'] = str(power(x,y)) if x and y else None
            rows[arm] = dict(totals=c,bins=[[list(k),x[k],y[k]] for k in sorted(x.keys()|y.keys())])
        return rows


def confirm(info,fp,stamp,actor,writes):
    _,ok,size,_ = stamp
    if fp is None or not ok or size!=fp[1] or size<32:
        return None,False,False
    info['intact'] += 1
    h = fp[0]
    prev = [w for w in writes if w[0]<stamp[0]]
    matches = [w for w in prev if h==w[2]]
    info['prior_write'] += int(bool(prev))
    info['prior_multiple_versions'] += int(len({w[2] for w in prev})>1)
    info['match'] += int(bool(matches))
    info['same_tick_write'] += int(any(w[0]==stamp[0] for w in writes))
    if len(matches)!=1:
        return h,False,False
    t,owner,_ = matches[0]
    diff = owner!=actor
    info['unique'] += 1
    info['other'] += int(diff)
    info['later_write_before_read'] += int(any(w[0]>t for w in prev))
    info['tied_at_write'] += int(sum(w[0]==t for w in prev)>1)
    return h,True,diff


def run(cache,name,seal):
    before,after = [cache/(name+tag) for tag in ('-calls303.jsonl','-outcomes303.jsonl')]
    must(u.digest(before)==seal['calls'] and u.digest(after)==seal['outcomes'])
    roster = labels(cache,name)
    calls,writes = audit(cache,name)
    info = Counter(audit=sum(map(len,calls.values())),audit_keys=len(calls))
    strata = [Counter(),Counter()]
    tracked = [defaultdict(list),defaultdict(list)]
    bodies = defaultdict(set)
    every = Counts()
    joined = Counts()
    with before.open('rb') as f,after.open('rb') as g:
        for i,j in zip(f,g,strict=True):
            r = json.loads(i)
            meta,fp = json.loads(j)
            must(r[0]==meta)
            sid,actor,obj = meta
            info['observed'] += 1
            if sid not in roster:
                info['unlabeled'] += 1
                continue
            owner,y = roster[sid]
            must(owner==actor)
            every.add(r,y)
            group = calls.get(tuple(meta),[])
            if len(group)!=1:
                info['no_key' if not group else 'repeated'] += 1
                continue
            joined.add(r,y)
            stamp = group[0]
            key = actor,obj,stamp[3]
            info['linked'] += 1
            h,unique,diff = confirm(strata[y],fp,stamp,actor,writes.get(obj,[]))
            if h:
                bodies[obj].add(h)
            tracked[y][key].append((stamp[0],sid,r,h,unique,diff))
    must(info['observed']==seal['counts']['first'])
    info['paths_received'] = len(bodies)
    info['different_bodies'] = sum(len(v)>1 for v in bodies.values())
    samples = Counter()
    cohorts = {k:Counts() for k in ('paired','both_intact','same_body','other_author')}
    for k in tracked[0].keys() & tracked[1].keys():
        for a,b in zip(sorted(tracked[0][k]),sorted(tracked[1][k])):
            cohorts['paired'].pair(a[2],b[2])
            samples['pairs'] += 1
            for n,x in zip(('listed','msg','doc','file'),range(1,5),strict=True):
                av,bv = a[2][1][1][x],b[2][1][1][x]
                samples[n+'_any'] += av|bv
                samples[n+'_different'] += av^bv
            if a[3] and b[3]:
                cohorts['both_intact'].pair(a[2],b[2])
                if a[3]==b[3]:
                    cohorts['same_body'].pair(a[2],b[2])
                    samples['same_and_both_unique'] += int(a[4] and b[4])
                    samples['same_and_both_other'] += int(a[5] and b[5])
            if a[5] and b[5]:
                cohorts['other_author'].pair(a[2],b[2])
    print(name,info,strata,samples,flush=True)
    return dict(info=info,versions=strata,pairs=samples,every=every.export(),linked=joined.export(),
                **{k:v.export() for k,v in cohorts.items()})


if __name__=='__main__':
    must(sys.argv[2:] in ([],['--write']))
    must(u.digest(SEAL)=='4b7cc6e071228991d1c60e0a119f3bbf66de4e5475e66185a43c7d9fd97e39eb')
    doc = json.loads(SEAL.read_bytes())
    must(all(u.digest(p)==doc['pins'][p.name] for p in (HERE/'capture303.py',HERE/'PLAN303.md')))
    res = {n:run(Path(sys.argv[1]),n,doc['inputs'][n]) for n in NAMES}
    out = dict(seal=u.digest(SEAL),program=u.digest(Path(__file__)),bound=u.digest(HERE/'bound299c.py'),data=res)
    blob = json.dumps(out,ensure_ascii=True,sort_keys=True,indent=2)+'\n'
    if sys.argv[2:]==['--write']:
        with TARGET.open('x',encoding='utf8',newline='\n') as f:
            f.write(blob)
    must(TARGET.read_text('utf8')==blob)
