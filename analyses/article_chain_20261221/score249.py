"""Audit only frozen predictions and actual counter applications from 249."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
import zlib

import live249 as x
import score245 as s
from score243f import passes, median2
from live248 import read
from live249 import HERE, check, MODES, SIZES, GAP, UNKNOWN, digest
from score199 import groups

OUT = HERE/'score249.json'
PIN = HERE/'records249.sha256'


def sealed():
    check(digest(x.OUT)==PIN.read_text(encoding='ascii').strip())
    data = read(x.OUT)
    check(x.pins()==data['pins']==json.loads(x.LOCK.read_bytes()))
    check(data['original_delivery'] is data['corporate'] is None)
    check(len(data['records'])==384 and len(data['changes'])==528)
    delta = data['clock']['delta_ns']
    check(sum(n for k,n in delta)==20000 and all(k>=0 and n>0 for k,n in delta))
    return data


def order(rows,reverse):
    return reversed(rows) if reverse else iter(rows)


def expected(batches,saved):
    rows = []
    pos = 0
    for events,owners,_ in batches:
        group = []
        last = events[-1]
        cut = last['at']
        for k,call in zip(owners,last['calls'],strict=True):
            grant = [e for e in events[:-1] if e['token']==call['token']]
            life = min([call['available']+GAP,10**12]+
                       [min(d['until'],d['issued']+GAP) for d in grant])-cut
            a,b,_,lane = saved[pos]
            check(0<life<=GAP and lane==k+1)
            group.append((pos,(k,a,b,k,life)))
            pos += 1
        rows.append(group)
    check(pos==len(saved))
    return rows


def verify_changes(public,ledger,design,refs,case,side,rev):
    trials = iter(public)
    bins = Counter()
    cells = defaultdict(Counter)
    for group in design:
        if len(set(d[0] for _,d in group))==1:
            for _,(k,a,b,_,_) in group:
                bins[k,a,b] += 1
            continue
        journal,issued,rows = next(trials)
        required = {'unchanged':[], 'change':[[side,4]],'silent':[[side,4]],
                    'restore':[[side,4],[side,3]], 'recreate':[[side,0],[side,3]],
                    'common':[[2,4],[2,3]], 'missing':[[2,0]]}
        check(journal==required[case] and len(rows)==len(group))
        prior = issued
        for row in order(rows,rev):
            check(0<prior<=row[10]<=row[11]<=row[12])
            prior = row[12]
        for (j,ref),row in zip(group,rows,strict=True):
            check(tuple(row[:5])==ref)
            k,a,b,_,life = ref
            whole,equal,ok,used,fixed,t,use,end = row[5:]
            check(all(type(z) is bool for z in (whole,equal,ok)))
            stale = any(i in (2,k) for i,_ in journal)
            within = 0<t<=use<=end<life
            stamp = case=='silent' or not stale
            check(whole==(case in ('silent','unchanged')))
            check(equal==(case!='missing' and not (case=='change' and k==side)))
            check(ok==(stamp and within))
            check((used,fixed)==((a,b) if ok else UNKNOWN))
            bins[k if ok else -1,used,fixed] += 1
            bit = 1<<refs[j][3]
            strict = 0<issued<t<use<end<life
            for key,hold in (('no_check',within),('global',whole and within),
                             ('values',equal and within),('scoped',ok)):
                cell = cells[key]
                cell.update(n=1, stale=int(stale), valid=int(not stale),
                    rejected_stale=int(stale and not hold),
                    kept_stale=int(stale and hold), stale_single=int(stale and hold and a.bit_count()==1),
                    eligible=int(not stale and within), kept=int(not stale and hold),
                    correct=int(not stale and hold and a==bit),
                    excluded=int(not stale and hold and not a&bit),
                    offered_correct=int(not stale and a==bit),
                    strict_eligible=int(not stale and strict), strict_kept=int(not stale and strict and hold),
                    strict_stale=int(stale and strict), strict_bad=int(stale and strict and hold),
                    ambiguous_before=int(a.bit_count()!=1),expired=int(not within))
    check(next(trials,None) is None)
    check(sorted([*k,v] for k,v in bins.items())==ledger)
    return cells


def historical(past,key,design):
    lengths = [len(g) for g in design]
    old = []
    for arm in (*x.u.REMOTE[:4],*x.u.LOCAL[:2]):
        run = past[key+arm]
        if arm in x.u.REMOTE:
            log = run[0][0]
            col = x.u.h.ROW.index('used')
        else:
            log = run[0]
            col = 9
        check([len(rows) for _,rows in log]==lengths)
        old.append([row[col] for _,group in log for row in group])
    return list(map(min,zip(*old,strict=True)))


def clock_rows(run,arm,design,rev,size):
    trace,ledger = run
    observed = arm in ('scoped','previous')
    width = len(zlib.compress(x.u.h.prev.b.z.BODY[:size]))
    bins = Counter()
    flat = []
    for (sent,end,rows),group in zip(trace,design,strict=True):
        check((sent>0 if observed else sent==-1) and len(rows)==len(group))
        prev = max(0,sent)
        for row in order(rows,rev):
            check(prev<=row[5]<=row[6]<=row[8]<=row[9]<=end)
            prev = row[9]
        for record,(j,entry) in zip(rows,group,strict=True):
            k,a,b,owner,life,begin,ready,checked,use,done,ok,left,right,n = record
            check(type(ok) is bool and k==entry[0] and n==width and j==len(flat))
            if observed:
                check(tuple(record[:5])==entry and ready<=checked<=use)
                check(ok==((done if arm=='scoped' else use)<life))
                check((left,right)==((a,b) if ok else UNKNOWN))
            else:
                check(checked==owner==-1 and life==0 and not ok and (a,b)==(left,right)==UNKNOWN)
            bins[k if ok else -1,left,right] += n
            flat.append((sent,record))
    check(sorted([*k,v] for k,v in bins.items())==ledger)
    return flat


def grade(key,flat,past,refs,pairs,first,heads,pooled,intervals):
    result = {}
    for arm in ('scoped','previous'):
        stats = defaultdict(Counter)
        ok = []
        tag = key+'/'+arm
        for j,(ref,prior) in enumerate(zip(refs,past,strict=True)):
            sent,row = flat[arm][j]
            _,a,_,_,_,begin,ready,checked,use,done,hold,mask,_,_ = row
            local = min(flat[m][j][1][8] for m in ('plain','split'))
            limit = min(prior,local)
            check(limit>0)
            q = ref[3]
            bit = 1<<q
            own = hold and mask==bit and 0<sent<use and done<GAP
            applied = own and sent<checked<use<done
            timely = dict(issued=a==bit,excluded=not a&bit,
                used_excluded=not mask&bit,ambiguous=mask.bit_count()!=1,
                own=own, local=own and sent<local, strict=own and sent<limit,
                confirmed=applied and checked<limit, completed=applied and done<limit,
                local_check=applied and checked<local, tied=checked==use,
                expired=not hold)
            ok.append(timely)
            tags = ['all',f'q{q}']
            if j in first:
                tags.extend(('first',f'first_q{q}'))
            for field in tags:
                stats[field].update(n=1,**{k:int(v) for k,v in timely.items()})
            for name,value in dict(receipt=sent,check=checked,usage=use,
                        extra=use-flat['plain'][j][1][8],before=begin,limit=limit,
                        local_limit=local,finish=done).items():
                intervals[tag][name].append(value)
        for q,a,b,_ in pairs:
            for field in ('pairs','pair_0'+str(q)):
                stats[field].update(n=1,**{k:int(ok[a][k] and ok[b][k])
                    for k in ('issued','local','strict','confirmed')})
        for q,positions in heads:
            check(all(refs[j][3]==q for j in positions))
            stats['changes'].update(n=1,observed=int(bool(positions)),
                **{k:int(bool(positions) and all(ok[j][k] for j in positions))
                   for k in ('issued','local','strict','confirmed')})
        if all('q'+str(k) in stats for k in range(6)):
            tests = [stats['q'+str(k)] for k in range(6)]
            stats['full'].update(n=1,**{f:int(passes([dict(c,strict=c[f]) for c in tests]))
                     for f in ('issued','local','strict','confirmed','completed')})
        result[arm] = stats
        for k,v in stats.items():
            pooled[tag][k].update(v)
    return result


def audit(root):
    data = sealed()
    records = data.pop('records')
    changes = data.pop('changes')
    old = s.load()['records']
    saved = s.r.previous.load()
    s.r.old.edge.order.provenance(root)
    controls = defaultdict(lambda:defaultdict(Counter))
    clocks = defaultdict(lambda:defaultdict(list))
    pooled = defaultdict(lambda:defaultdict(Counter))
    changes_by_run = {}
    per_run = {}
    for i,rec in enumerate(x.u.h.old.h.f.m.source(root)):
        refs = s.r.old.reference(rec)
        pairs,first = groups(refs)
        for mode in MODES:
            seats,batches = x.u.h.inputs(rec,i,mode)
            raw,tags = map(x.u.h.old.unpack,saved['records'][f'{mode}/control/{i}'])
            frozen = s.r.old.decode(raw)
            check(len(refs)==len(frozen)==len(tags))
            design = expected(batches,frozen)
            pause = {j for j,t in enumerate(tags) if x.u.h.old.TAGS[t] in s.r.PAUSE}
            _,heads,_ = s.r.transition_sets(rec,refs,pause)
            for rev in range(2):
                prefix = f'{i}/{mode}/{rev}/'
                for case in x.CASES:
                    for side in range(2 if case in ('change','restore','recreate','silent') else 1):
                        name = prefix+case+'/'+str(side)
                        packet = changes.pop(name)
                        verified = verify_changes(*packet,design,refs,case,side,rev)
                        changes_by_run[name] = verified['scoped']
                        for method,rows in verified.items():
                            controls[f'{mode}/{rev}/{case}'][method].update(rows)
                for size in SIZES:
                    name = prefix+str(size)+'/'
                    arms = {arm:clock_rows(records.pop(name+arm),arm,design,rev,size)
                            for arm in x.ARMS}
                    prev = historical(old,name,design)
                    per_run[name[:-1]] = grade(f'{mode}/{rev}/{size}',arms,prev,refs,pairs,
                                               first,heads,pooled,clocks)
    check(not changes and not records and len(pooled)==16 and len(controls)==28)
    for k,row in pooled.items():
        check(row['all']['n']==6088 and row['pairs']['n']==524 and
              row['changes']['n']==108 and row['full']['n']==4)
        check(row['all']['issued']==(5609 if 'clean' in k else 5465))
    for k,options in controls.items():
        n = 1259 if k.split('/')[-1] in ('unchanged','common','missing') else 2518
        check(all(m['n']==n for m in options.values()))
    return dict(records=digest(x.OUT),metadata=data,comparisons=controls,individual=changes_by_run,
          timing=pooled,runs=per_run,prior=digest(x.u.OUT),
          median2_ns={a:{k:median2(v) for k,v in d.items()} for a,d in clocks.items()})


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(s.r.verify_or_write(OUT,audit(Path(sys.argv[1])),len(sys.argv)==3))
