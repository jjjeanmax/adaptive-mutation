"""432B. Audit commits, replay four removals, and verify offline counts."""
from collections import Counter, defaultdict
from contextlib import closing
from itertools import product
import json
from pathlib import Path
import sqlite3

HERE = Path(__file__).resolve().parent


def check(ok):
    if not ok:
        raise ValueError('432B: inconsistent evidence')


def after(bits,code):
    if code.startswith('cancel'):
        return 0
    if code.startswith('swap'):
        return (0,2,1,3)[bits]
    return bits


def replay(db,rows,accepted,stored,order):
    """Same receiver order with zero, one or both result messages delivered."""
    y = []
    for subset in range(4):
        db.execute('DELETE FROM sink')
        if stored:
            db.execute('INSERT INTO sink VALUES(2,0,-1)')
        for w in order:
            if subset & accepted & (1<<w):
                a,b = rows[w]
                db.execute('INSERT INTO sink VALUES(?,?,?) ON CONFLICT(rev) DO NOTHING',
                           (a[1],a[2]+b[2],w))
        y.append(db.execute('SELECT * FROM sink WHERE author>=0').fetchall())
    return y


def expected(case,block):
    c,s,existing,x,z,loss = case
    copy = after(c,x) if x.endswith('before') else c
    pending = after(s,z) if z.endswith('before') else s
    writers = after(c,x)
    accept = after(s,z)
    eligible = 0 if existing else accept
    first = block//2
    chosen = first if eligible&(1<<first) else 1-first
    views,labels = [],[]
    for w in (0,1):
        m = 1<<w
        copy_bit = bool(copy&m)
        local = None if loss&1 else bool(pending&m)
        other = None if loss&1 else bool(pending&(3-m))
        saved = None if loss&2 else bool(existing)
        view = (copy_bit,local,other,saved)
        # Reconstruct the possible completions of the pre-dispatch observation.
        candidates = set()
        for own,peer,full in product((False,True),repeat=3):
            if all(a is None or a==b for a,b in zip(view[1:],(own,peer,full))):
                candidates.add((own and not full,own and not peer and not full))
        def sure(values):
            return next(iter(values)) if len(values)==1 else None
        enabled = sure({v[0] for v in candidates})
        pivotal = sure({v[1] for v in candidates})
        chosen_pred = sure({t for y,n in candidates for t in (y,n)})
        views.append((view,(enabled,chosen_pred,pivotal,copy_bit)))
        labels.append((bool(eligible&m),bool(eligible and chosen==w),
                       eligible==m,bool(writers&m)))
    return (copy,pending,bool(existing),writers,accept),views,labels


def metrics(groups,block,case,w,answers,truth,ok=None):
    c,s,existing,x,z,loss = case
    mode = 'late' if z.endswith('after') else 'stable'
    mask = str(loss)
    tags = ('all',mode,'loss'+mask,mode+'/'+mask,'copy/'+x,'summary/'+z,'block'+str(block))
    for k,name in enumerate(('sufficient','author','necessary','copy')):
        for rule,value in (('joint',answers[k]),('local',answers[0]),('replica',answers[3])):
            if k in (0,3) and rule!='joint':
                continue
            right = value is truth[k]
            error = value is not None and not right
            for tag in tags:
                row = groups[tag+'/'+name+'/'+rule]
                row.update(n=1,positive=int(truth[k]),exact=int(right),wrong=int(error),
                           exact_yes=int(right and truth[k]),exact_no=int(right and not truth[k]),
                           missing=int(value is None),false_yes=int(error and value),
                           false_no=int(error and not value))
                if ok is not None:
                    own,strict,used,fast = ok
                    row.update(own=int(own and right),strict=int(strict and right),
                               strict_yes=int(strict and right and truth[k]),
                               strict_no=int(strict and right and not truth[k]),
                               strict_error=int(strict and error),strict_use=int(used and right),
                               possible=int(strict),within=int(fast))


def score(rows):
    groups = defaultdict(Counter)
    facts = Counter()
    seen = set()
    twins = {}
    with closing(sqlite3.connect(':memory:',isolation_level=None)) as db:
        db.execute('PRAGMA temp_store=MEMORY')
        db.execute('CREATE TABLE sink(rev INTEGER PRIMARY KEY, total INTEGER, author INTEGER)')
        for block,value,case,first,arms in rows:
            check((block,case) not in seen and first in (0,1))
            seen.add((block,case))
            c,s,stored,x,z,loss = case
            (control,ref,empty),(record,clock,answers) = arms
            check(control==record and empty==[[],[]])
            before,requests,exists,final,accepted,log,fills,totals,inputs,views = record
            states,pred,labels = expected(case,block)
            check(record[:5]==states)
            check(inputs==[[(0,2,value+10),(1,2,value+11)]]*2)
            check(log==[(w,2,value+10+w,w) for w in (0,1) if final&(1<<w)])
            check(totals==([(2,2*value+21,-1)] if stored else fills))
            order = (block//2,1-block//2)
            y = replay(db,inputs,accepted,stored,order)
            check(not y[0] and y[3]==fills)
            facts.update(sets=1,control_first=int(first==0),replays=4,
                         written=int(bool(fills)),races=int(bool(y[1]) and bool(y[2])),
                         copied=int(bool(log)))
            for w in (0,1):
                bit = 1<<w
                copy_used = any(event[3]==w for event in log)
                written = any(event[2]==w for event in fills)
                critical = bool(fills) and not y[3-bit]
                truth = (bool(y[bit]),written,critical,copy_used)
                check(truth==labels[w])
                facts.update(both=int(copy_used and written),copy_only=int(copy_used and not written),
                             second_only=int(written and not copy_used),
                             neither=int(not written and not copy_used),
                             replaceable=int(written and not critical))
                (guess,observed,sent,received), = answers[w]
                check((views[w],guess)==pred[w])
                for t in (clock,ref):
                    check(t[0]<=t[1][w][0]<=t[1][w][1]<=t[1][w][2]<=t[1][w][3]
                          <=t[1][w][4]<=t[2])
                start,take,opening,_,_ = clock[1][w]
                check(start<=observed<=sent<=received)
                fast = received-clock[0]<250_000_000
                def meets(mark,base):
                    return fast and received<mark and all(
                        received-p<base-q for p,q in zip((clock[0],start,take),
                                                         (ref[0],*ref[1][w][:2])))
                ok = (fast and received<opening,meets(opening,ref[1][w][2]),
                      meets(clock[2],ref[2]),fast)
                check(not ok[1] or ok[2])
                metrics(groups,block,case,w,guess,truth,ok)
                # Same worker, primary update, order and data. Only the extra
                # pending recipient differs, with and without a reserve.
                if (not stored and z=='base' and copy_used and x=='base'
                        and s in (0,bit,3)):
                    key = (block,c,loss,w)
                    lane = twins.setdefault(key,{})
                    check(s not in lane)
                    lane[s] = (inputs[w],log,guess[2],critical,ok[1])
    contrast = defaultdict(Counter)
    for (block,c,loss,w),lane in twins.items():
        bit = 1<<w
        if set(lane)!={0,bit,3}:
            check(len(rows)<12800)
            continue
        required = lane[bit]
        for tag,i in (('none',0),('backup',3)):
            other = lane[i]
            check(other[:2]==required[:2] and required[3] and not other[3])
            exact = required[2] is True and other[2] is False
            contrast[tag+'/'+str(loss)].update(n=1,exact=int(exact),strict=int(exact and other[4] and required[4]))
    return dict(counts=dict(groups),facts=facts,contrasts=dict(contrast))


def verify():
    doc = json.loads((HERE/'results432b.json').read_bytes())
    seal = json.loads((HERE/'seal432b.json').read_bytes())
    check(doc['seal']==seal and seal['blocks']==12800 and seal['repeats']==4)
    conditions = ('base','swap_before','cancel_before','swap_after','cancel_after')
    groups = defaultdict(Counter)
    facts = Counter()
    for block in range(4):
        for case in product(range(4),range(4),range(2),conditions,conditions,range(4)):
            states,views,labels = expected(case,block)
            for w,(view,p) in enumerate(views):
                metrics(groups,block,case,w,p,labels[w])
                _,written,critical,copied = labels[w]
                facts.update(both=int(copied and written),copy_only=int(copied and not written),
                             second_only=int(written and not copied),neither=int(not written and not copied),
                             replaceable=int(written and not critical))
            facts.update(sets=1,replays=4,written=sum(x[1] for x in labels),
                         races=int(all(x[0] for x in labels)),copied=int(any(x[3] for x in labels)))
    check(set(doc['counts'])==set(groups))
    check(doc['facts']==dict(facts,control_first=doc['facts']['control_first']))
    for k,row in groups.items():
        c = doc['counts'][k]
        check(all(c[f]==n for f,n in row.items()))
        check(c['strict']<=c['own']<=c['exact'] and c['strict']<=c['strict_use']<=c['exact'])
        check(c['strict_yes']+c['strict_no']==c['strict'] and c['strict_yes']<=c['exact_yes']
              and c['strict_no']<=c['exact_no'])
        check(c['strict']+c['strict_error']<=c['possible']<=c['within']<=c['n'])
        if k.startswith('all/'):
            print(k,c['exact'],c['wrong'],c['missing'],c['strict'],c['strict_use'])
    check(len(doc['contrasts'])==8)
    for k,c in doc['contrasts'].items():
        check(c['n']==16 and c['exact']==(16 if k.endswith('/0') else 0) and c['strict']<=c['exact'])
    print(doc['facts'],doc['contrasts'])


if __name__=='__main__':
    verify()
