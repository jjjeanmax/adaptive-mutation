"""Previous-response diagnostic. Do not join task labels here."""
from collections import Counter, defaultdict
from pathlib import Path
import heapq
import sys
import predict206 as a
from predict206 import c, HERE, LAB, Completed, digest, check, save, v
from phase_request_length_diagnostic import LengthDiagnostic
from phase_request_history import Query
from phase_request_series import Intake, Link

CASES = ('clean','service','recipient','length','both','related','all','hidden','novel')
BITS = ('clean','service','recipient','length')
CONTROL = ('service','both','related','all','hidden')
FROZEN = '50c0d182e83e1be2cb01c364423308fa5c48db24c329e3d4ce79cfe1022fe360'


def pins():
    paths = (HERE/'PLAN206B.md',Path(__file__),LAB/'phase_request_length_diagnostic.py')
    check(digest(HERE/'sealed206.json')==FROZEN and digest(HERE/'live204.json')==v.prev.previous.RAW)
    return dict(parent=a.pins(),prior=FROZEN,control=v.prev.previous.RAW,
                **{x.name:digest(x) for x in paths})


def observations(rows):
    for rec in rows:
        for e in rec['events']:
            if e['source']=='http' and e['target']!='peer' and e['received_s']<24:
                yield (e['method'],e['bytes']),e['status'],rec.get('family')


def train(folder):
    hist = {}
    groups = defaultdict(set)
    for split in ('train','validation'):
        dist = defaultdict(Counter)
        for key,code,group in observations(v.p.archives.p.partition(folder,split)):
            dist[key][code]+=1
            if split=='train':
                groups[key].add(group)
        hist[split] = dist
    table = {}
    for key,counts in hist['train'].items():
        if (len(counts)==1 and sum(counts.values())>=10 and len(groups[key])>=3 and
                counts.keys()==hist['validation'][key].keys()):
            table[key] = next(iter(counts))
    return table,[[*k,t,hist['train'][k][t],len(groups[k]),hist['validation'][k][t]]
                  for k,t in sorted(table.items())]


def coverage(rows,table):
    totals = Counter(n=0,covered=0,errors=0)
    for key,c,_ in observations(rows):
        totals.update(n=1,covered=int(key in table),errors=int(key in table and table[key]!=c))
    return totals


def distort(case,method,service,recipient,length,table):
    wrong = 401 if service==200 else 200
    if case in ('length','related','all'):
        length = min((n for (m,n),c in table.items() if m==method and c==wrong),default=None)
    if case in ('service','both','all','related','hidden','novel'):
        service = wrong
    if case in ('recipient','both','all'):
        recipient = recipient._replace(code=wrong)
    if case=='hidden':
        length = None
    if case=='novel':
        length = max(n for _,n in table)+1
    return service,recipient,length


class Feed(a.Feed):
    def __init__(self,scope,models,table,veto,flags,missing):
        self.stream = LengthDiagnostic(scope,*models,table=table,veto=veto)
        self.lost = flags
        self.case = 'no_bit' if missing else 'pair'
        self.queue = []
        self.questions = 0


def replay(data,scope,models,table,veto,case,lost,under,missing=False):
    raw,groups,times,receipts,lengths = data
    feed = Feed(scope,models,table,veto,lost,missing)
    predictions = []
    for at,batch in groups:
        tick = at+10
        answers = feed.estimate(tick,times[batch[0][0]],batch)
        predictions.extend(item[2] for item in answers)
        codes,sizes = {},{}
        for j,x,l in batch:
            rid = l.request
            code,other,size = raw[j][2][1],receipts[rid],lengths[j]
            if under[j]:
                code,other,size = distort(case,x.query.method,code,other,size,table)
            codes[rid] = code
            sizes[rid] = size
            heapq.heappush(feed.queue,a.Delivery(other.arrived,j,other))
        check(feed.stream.close(tuple(l for _,_,l in batch),tick+4,codes,
                                verified=True,lengths=sizes))
    return predictions,feed.stream.counts


def local(models,table):
    records = c.read('live204')['records']
    ready = []
    for seq,(_,hidden,_) in zip(records,v.live.design(),strict=True):
        calls,times,receipts,raw = [],[],{},[]
        scope = tuple(seq[0][0][:3])
        for j,(key,_,_,run) in enumerate(seq):
            w = v.live.Work(*key)
            check(scope==w[:3])
            ts = run[0]
            x = Intake(Query(w.request,w.session,w.resource,'GET'),w.service)
            calls.append((ts[1],((j,x,Link(w.request,w.session)),)))
            raw.append((None,None,(None,200)))
            times.append(ts[1])
            receipts[w.request] = Completed(scope,w.request,w.session,w.session,200,ts[5])
        ready.append((scope,(raw,calls,times,receipts,[15]*4),[hidden]*4))
    answers = {}
    for veto in (False,True):
        for case in CONTROL:
            for index in range(4):
                values = []
                for scope,data,flags in ready:
                    row,_ = replay(data,scope,models,table,veto,case,flags,[k==index for k in range(4)])
                    values.extend(row)
                answers[f'{int(veto)}/{case}/{index}'] = v.m.p.coded(values)
    return answers


def freeze(folder,root):
    stamp = pins()
    models = a.build()
    table,registered = train(folder)
    checked = {k:coverage(v.p.archives.p.partition(folder,k),table) for k in ('test','r06')}
    control = local(models,table)
    jobs = {}
    for i,rec in enumerate(v.p.archives.m.source(root)):
        sizes = [k[1] for k,_,_ in observations([rec])]
        data = (*a.source(rec),sizes)
        check(len(data[0])==len(sizes))
        for mode in v.MODES:
            lost = tuple(v.p.archives.m.losses(len(sizes),mode,i))
            for missing in (False,True):
                for case in (BITS if missing else CASES):
                    for veto in (False,True):
                        result,stats = replay(data,v.m.p.SCOPE,models,table,veto,case,lost,lost,missing)
                        key = f'{mode}/{i}/{int(missing)}/{int(veto)}/{case}'
                        jobs[key] = [v.m.p.coded(result),stats]
        print(i+1,flush=True)
    check(stamp==pins() and len(jobs)==624 and len(control)==40)
    return dict(pins=stamp,table=registered,coverage=checked,control=control,jobs=jobs)


if __name__=='__main__':
    save('sealed206b',freeze(Path(sys.argv[1]),Path(sys.argv[2])),sys.argv[3:])
