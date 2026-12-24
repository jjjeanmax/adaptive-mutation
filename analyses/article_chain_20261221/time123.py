"""Retrospective matched contrasts. Never supplies phase or client identities to a model."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
from decimal import Decimal, localcontext
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import lanes122 as l
from lanes122 import require

BOUNDS=(100,1000,5000,10000)  # microseconds
PINS={'single':'fe808225476656b1b132f70227bb92b584db287c310d89a674bbd9484c09b4b4',
      'bursts':'d036a5bf64f9960c5ace74293535cf75ea598b9c7b707e1a76ce3ec70fac061b'}
ROLES=('no_reply','in_snapshot','masked','late_window')
WINDOW=('both_50','one_50','zero_50','incomplete_50')


@dataclass(frozen=True)
class View:
    key: tuple       # stream and cut
    stratum: tuple   # profile, address policy, source phase, application lag
    age: Decimal     # request after transition in ns
    side: str
    status: str
    window: str
    service: bool
    kind: str


def window(frame):
    # A decision-time observable, invariant to exchanging the two sources.
    if None in frame['parts']:
        return 'incomplete_50'
    n=sum(bool(part['tail']) and part['tail'][-1][0]>=frame['until']-l.q.STEP
          for part in frame['parts'])
    return ('zero_50','one_50','both_50')[n]


def selected(record,calls,messages,grid):
    ts,qs=l.z.stats.reference(record)
    by_cut=dict(zip((t for t,_,_ in calls),l.delivered(messages,calls),strict=True))
    require(len(by_cut)==len(calls),'duplicate cut')
    index=l.index(record)
    for use,view in zip(grid,l.visible(calls,grid),strict=True):
        j=bisect_right(ts,use)-1
        if not view or qs[j] not in (2,5) or use-ts[j]>=l.DUE:
            continue
        cut,at,label=view
        if bisect_left(ts,cut)-1!=j:
            continue
        if label==qs[j]:
            side='correct'
        elif j and label==qs[j-1]:
            side='previous'
        else:
            continue
        last,frame=by_cut[cut]
        kind,status=l.exposure(index,frame,ts[j],cut)
        block=(record.get('profile','r04'),record['mode'],qs[j-1] if j else -1,use-cut)
        yield str(qs[j]),View((record['run_id'],cut),block,cut-ts[j],side,status,
                              window(frame),last>=ts[j],kind)


def audit(views,expected):
    for side in ('previous','correct'):
        out=Counter()
        for v in views:
            if side==v.side:
                out.update(['n',v.kind,v.status])
                if v.service:
                    out.update(['service','service_'+v.kind,'service_'+v.status])
        require(dict(out)==expected[side],'lane census mismatch')


def retained(views):
    # Use the first eligible application per delivered request, even if a later
    # one would improve age matching. View generation is chronological per run.
    chosen={}
    for v in views:
        if v.key in chosen:
            require(v.stratum[-1]>chosen[v.key].stratum[-1],'application order')
        else:
            chosen[v.key]=v
    return list(chosen.values())


def optimal(left,right,cap):
    # In a fixed stratum cut and application ages differ by a constant.
    # Uncrossing two feasible pairs preserves the caliper and never increases
    # total absolute distance. A prefix DP can therefore use sorted pairs.
    a,b=(sorted(rows,key=lambda v:(v.age,v.key)) for rows in (left,right))
    require(cap>=0 and len({v.stratum for v in a+b})<=1 and
            len({v.key for v in a+b})==len(a)+len(b),'matching scope')
    prev=[(0,0)]*(len(b)+1)
    back=[None]
    for x in a:
        row=[(0,0)]
        action=bytearray(len(b)+1)
        for j,y in enumerate(b,1):
            best=prev[j]
            if row[-1]>best:
                best=row[-1]
                action[j]=1
            d=abs(x.age-y.age)
            if d<=cap:
                m,neg=prev[j-1]
                proposed=(m+1,neg-d)
                if proposed>best:
                    best=proposed
                    action[j]=2
            row.append(best)
        prev=row
        back.append(action)
    i,j=len(a),len(b)
    result=[]
    while i and j:
        step=back[i][j]
        if step==2:
            result.append((a[i-1],b[j-1]))
        i-=int(step!=1)
        j-=int(step!=0)
    require((len(result),-sum(abs(x.age-y.age) for x,y in result))==prev[-1],'optimal score')
    return result[::-1]


def paired(views,cap):
    groups=defaultdict(lambda:{'previous':[],'correct':[]})
    for v in views:
        groups[v.stratum][v.side].append(v)
    pairs=[]
    for group in sorted(groups):
        block=groups[group]
        pairs.extend(optimal(block['previous'],block['correct'],cap))
    require(len({v.key for pair in pairs for v in pair})==2*len(pairs),'reused request')
    return pairs


def summarize(views,pairs,cap):
    summary={'n':len(pairs),'max_gap_ns':str(max((abs(x.age-y.age) for x,y in pairs),default=0))}
    digest=sha256()
    for x,y in pairs:
        require(x.side=='previous' and y.side=='correct' and x.stratum==y.stratum
                and abs(x.age-y.age)<=cap,'matched pair')
        digest.update((repr((x.key,y.key))+'\n').encode())
    summary['pair_sha256']=digest.hexdigest()
    for i,side in enumerate(('previous','correct')):
        group=[pair[i] for pair in pairs]
        count=sum(v.side==side for v in views)
        obs=Counter(v.status for v in group)
        times=Counter(v.window for v in group)
        require(sum(obs[k] for k in ROLES)==sum(times[k] for k in WINDOW)==len(pairs),'bins')
        summary[side]=dict(eligible=count,unpaired=count-len(pairs),runs=len({v.key[0] for v in group}),
                           status=obs,window=times,
                           service_routine_only=sum(v.service and v.kind=='legit_only' for v in group))
    for k in ('no_reply','in_snapshot','both_50'):
        def hit(v):
            return v.status==k or v.window==k
        summary[k]=dict(previous_only=sum(hit(x) and not hit(y) for x,y in pairs),
                        correct_only=sum(hit(y) and not hit(x) for x,y in pairs),
                        both=sum(hit(x) and hit(y) for x,y in pairs))
    return summary


def describe(views,expected):
    audit(views,expected)
    unique=retained(views)
    rows={}
    for us in BOUNDS:
        cap=1000*us
        pairs=paired(unique,cap)
        rows[str(us)]=summarize(unique,pairs,cap)
        if us==1000:
            profiles={}
            for profile in sorted({v.stratum[0] for v in unique}):
                pool=[v for v in unique if v.stratum[0]==profile]
                profiles[profile]=summarize(pool,[p for p in pairs if p[0].stratum[0]==profile],cap)
            require(sum(r['n'] for r in profiles.values())==len(pairs),'profiles')
    return dict(repeated=len(views)-len(unique),by_microseconds=rows,profiles_1000=profiles)


def analyze(root,mode):
    name=mode+'122_lanes'
    require(l.o.sha(l.o.HERE/(name+'.json'))==PINS[mode],'lane source')
    reference=l.z.read(name)
    results={}
    for archive,size in (('r04',72),('r06',216)):
        groups={'2':[],'5':[]}
        runs=set()
        for row in l.rows(root,mode,archive):
            rec=row[0]
            require(rec['run_id'] not in runs and rec['mode'] in ('static','mutated')
                    and (rec.get('profile') in l.q.order.PROFILES if archive=='r06'
                         else 'profile' not in rec),'scope')
            runs.add(rec['run_id'])
            for phase,v in selected(*row):
                groups[phase].append(v)
        require(len(runs)==size,'streams')
        results[archive]={p:describe(views,reference[archive][p]) for p,views in groups.items()}
    return dict(mode=mode,retrospective=True,source_sha256=PINS[mode],archives=results)


if __name__=='__main__':
    root,mode,*flags=sys.argv[1:]
    require(mode in PINS,'mode')
    with localcontext() as ctx:
        ctx.prec=60
        result=analyze(Path(root),mode)
    l.z.stats.write(mode+'123_time',result,flags)
    for a,r in result['archives'].items():
        print(mode,a,[v['by_microseconds']['1000']['n'] for v in r.values()])
