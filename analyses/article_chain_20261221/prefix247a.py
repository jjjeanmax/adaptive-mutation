"""Passive prefix collisions. No training or timings. Keys never leave memory."""
from collections import Counter, defaultdict
from itertools import groupby, product
from pathlib import Path
import sys
import score246 as s
from score246 import cap, check, HERE, a, verify_or_write
from phase_request_handler_history import CATALOG, OPEN, handler

OUT = HERE/'prefix247a.json'


def key(hist, now, objects=False):
    """Previous method, kind, status and service equality, never current result."""
    sites, ids = {}, {}
    def part(x):
        method, kind, site, obj = x
        row = (method, kind, sites.setdefault(site,len(sites)))
        return row+(ids.setdefault((site,obj),len(ids)),) if objects else row
    return tuple(part(x)+(code,) for x,code in hist)+(part(now),)


def post(hist):
    for i in reversed(range(len(hist))):
        x,code = hist[i]
        if x[0]=='POST' and x[1]==OPEN and code==200:
            return hist[i:]
    return ()


def r08(root):
    for run in a.ARCH.m.source(root):
        active = {}
        rows = []
        for _,batch in groupby(a.ARCH.m.incoming(run),lambda e:e[0]):
            staged = []
            for _,(_,before,(service,path),method),(after,status) in batch:
                x = (method,handler(method,path),service,path)
                check((before!=after)==(x[1]==OPEN and status==200))
                staged.append((before,after,x,status))
                # Later aliases in a tied group are not live yet.
                rows.append((active.get(before),x))
            # Only retain serial, confirmed single-line groups. A simultaneous
            # block interrupts complete history until a later standalone open.
            lineage = {}
            groups = Counter()
            for before,after,x,status in staged:
                first = lineage.pop(before,before)
                groups[first] += 1
                lineage[after] = first
            for before,after,x,status in staged:
                full,h = active.pop(before,(True,()))
                first = lineage.get(after)
                if first is None or groups[first]!=1:
                    active[after] = (False,())
                else:
                    active[after] = (full,h+((x,status),))
        for (prior,x),ref in zip(rows,s.reference(run),strict=True):
            yield prior,x,ref[3],ref[2]=='legit',ref[5]


def train(folder):
    for run in a.source(folder,'train'):
        lines=[(True,()),(True,())]
        pending=[]
        overlap=False
        rows={}
        for _,idx,data,status in cap.p.timed(run):
            if idx is not None:
                method,site,kind=data
                x=(method,kind,site,run['events'][idx]['path'])
                rows[idx]=(tuple(lines),x)
                pending.append((x,status))
                if len(pending)>1:
                    overlap=True
                    lines=[(False,()),(False,())]
            else:
                # A line's earlier response must have arrived before its next
                # request. Reject histories with multiple compatible updates.
                candidates=[item for item in pending if item[1]==status]
                check(candidates)
                if len(pending)==1 and not overlap:
                    full,h=lines[data]
                    lines[data]=(full,h+(candidates[0],))
                else:
                    lines[data]=(False,())
                pending.remove(candidates[0])
                if not pending:
                    overlap=False
        refs=a.ARCH.p.targets(run)
        for idx,(prefix,x) in rows.items():
            who,q=refs[idx]
            if who is not None:
                yield prefix[who],x,q if who else 0,who==0,False
            else:
                yield None,x,None,False,False


def sql():
    # Deterministic symbolic projection of test_control246.cycles.
    opening=(('POST',OPEN,0,99),200)
    for previous,length,width in product(range(1,9),range(1,6),range(1,4)):
        h=()
        for i in range(previous+1):
            h+=(opening,)
            for j in range(5 if i==previous else length):
                x=('GET',CATALOG,0,j%(width if i==previous else 3))
                if i==previous:
                    yield (True,h),x,0,True,False
                h+=((x,200),)


def collect(rows):
    counts=Counter()
    groups=defaultdict(lambda:defaultdict(Counter))
    earlier=defaultdict(Counter)
    for prior,x,q,regular,edge in rows:
        counts['total']+=1
        counts['unknown']+=int(q is None)
        if x[0]!='GET' or q is None:
            continue
        label='routine' if regular else f'q{q}'
        counts['GET_'+label]+=1
        if prior is None:
            continue
        full,h=prior
        ph=post(h)
        if (len(ph)==1 and x[1]==CATALOG and x[2]==ph[0][0][2]):
            preceding='no_prefix'
            if len(h)>1:
                (method,kind,site,_),code=h[-2]
                preceding=f'{method}/{kind}/{code}/'+('same' if site==x[2] else 'other')
            earlier[preceding][label]+=1
        for window,past in [('origin',h if full else None),('open',ph or None)]:
            if past is None:
                continue
            for obj in (False,True):
                view=window+('_items' if obj else '')
                cell=groups[view][key(past,x,obj)]
                cell[label]+=1
                if edge:
                    cell['boundary_'+label]+=1
    return counts,groups,earlier


def summary(data,control):
    counts,groups,earlier=data
    scopes={}
    for view,g in groups.items():
        d=scopes[view]={'distinct':len(g),'totals':sum(g.values(),Counter())}
        for label in ('q3','q5'):
            mixed=[v for v in g.values() if v['routine'] and v[label]]
            d[label]=dict(mixed=len(mixed),counts=sum(mixed,Counter()),
                          unavoidable=sum(min(v['routine'],v[label]) for v in mixed))
        cells=[]
        for i in range(1,6):
            books=[k for k in control[view] if k[-1][1]==CATALOG and len(post_key(k))==i]
            intersect=[k for k in books if g.get(k,{}).get('q3') or g.get(k,{}).get('q5')]
            cells.append(dict(position=i,archive=sum((g[k] for k in books if k in g),Counter()),
                              sql=sum(control[view][k]['routine'] for k in books),
                              matching_sql=sum(control[view][k]['routine'] for k in intersect),
                              mixed=len(intersect)))
        d['sqlite']=cells
    return dict(counts=counts,views=scopes,previous_before_open=earlier)


def post_key(k):
    return k[max(i for i,x in enumerate(k[:-1]) if x[1]==OPEN):-1]


def run(folder,root):
    control=collect(sql())
    data={'sqlite':control,'train':collect(train(folder)),'r08b':collect(r08(root))}
    check([x[0]['total'] for x in data.values()]==[600,24706,6088])
    pins={f.name:a.c.digest(f) for f in (HERE/'test_control246.py',HERE/'control246.py',
                                        HERE/'support246.json',HERE/'capture246.py',
                                        HERE/'score138.py',HERE/'measure138.py',
                                        HERE/'capture221.py',HERE/'prepare135.py',
                                        HERE/'ownership108.py',Path(__file__))}
    return dict(views={k:summary(v,control[1]) for k,v in data.items()},pins=pins,
                corporate=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(OUT,run(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
