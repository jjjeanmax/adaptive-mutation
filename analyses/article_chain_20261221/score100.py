"""Paired clocks, task boundaries and matched reads for ENTRY100."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score99 as stats
from score99 import (MODES, START, STEP, HORIZON, PROFILES, PIN, HERE, read, require,
                     sha, data, streams, visible, compare, SLOTS)
from audit98 import records
from score98 import schedule
from changes99 import analyze
from choice100 import RULES, choose
from timed99 import timing
from measure100 import FILES
from cadence85 import quantile

OFFSETS = (0,1,2,3)
PROFILES5 = ('test',)
KEYS = ('n','hit','wrong','unknown','late','false_active','false_routine',
        'use_n','use_hit','use_wrong','use_unknown','use_late','use_false_active',
        'use_false_routine','routine_alert','first_hit','first_wrong','first')
GROUPS = ('all','q34','q45','return0',*('q'+str(i) for i in range(1,6)))


def transitions(ts,qs,choices,at,prior=None):
    rows = analyze(ts,qs,choices,at)
    table = {k:Counter() for k in GROUPS}
    for i,(before,r) in enumerate(rows):
        if prior is not None:
            require((before,r['q'])==(prior[i][0],prior[i][1]['q']),'misaligned transition')
        base = r if prior is None else prior[i][1]
        q = r['q']
        fields = ['all','q'+str(q) if q else 'return0']
        if (before,q) in ((3,4),(4,5)):
            fields.append('q'+str(before)+str(q))
        for f in fields:
            c = table[f]
            c.update(n=1,no_opportunity=r['no_opportunity'],wrong_after=r['wrong_after'])
            for k in ('hit','paired','held','paired_held'):
                c[k] += int(r[k])
                c['lost_'+k] += int(base[k] and not r[k])
                c['gained_'+k] += int(r[k] and not base[k])
    return rows,table


def contrasts(groups):
    output = {}
    for a,b in [(0,3),(0,5),(3,5),(4,5)]:
        row = compare(groups,a,b,benign=a==0)
        old = row.pop('outcomes')
        row['outcomes'] = {name:old[k] for name,k in zip(RULES,SLOTS,strict=True)}
        output[f'q{a}_q{b}'] = row
    return output


def total(table):
    group = Counter()
    for c in table.values():
        group.update(stats.finish(c))
    return group


def per_run(cells):
    group = stats.finish(cells)
    return {k:group[k] for k in KEYS}


def check_time(uid,log,record):
    name,raw = record
    require(uid==name,'time trace does not match')
    return timing(raw,[choose(log,j,'entry34') for j in range(0,len(log),4)])


def observed(mode,source):
    trace = read(mode+'100_trace')
    require(trace['mode']==mode and trace['prior']==source and trace['model']==PIN and
            trace['files']=={s:sha(HERE/s) for s in FILES},'worker or model changed')
    return trace['runs']


def live(trace,truth):
    tables = {p:stats.blank() for p in PROFILES}
    filtered = {p:stats.blank() for p in PROFILES}
    counters = {k:Counter() for k in GROUPS}
    lengths,wait = [],[]
    changes = Counter()
    details = {}
    for pos,(uid,log,replies,queue) in enumerate(trace):
        if pos<36:
            continue
        p,ts,qs,routine = truth[uid]
        wait.extend(queue)
        calls,latencies = [],[]
        local = stats.blank()
        for j,(i,q,parsed,done) in enumerate(replies):
            t = START*(j+1)
            lengths.append(done-t)
            calls.append(q)
            latencies.append(done)
            guarded = 6 if i==len(log)-1 or done>t+stats.DUE else q
            changes.update(removed_final=int(q!=guarded and i==len(log)-1),
                           removed_deadline=int(q!=guarded and i!=len(log)-1))
            for cells,answer in ((tables[p],q),(filtered[p],guarded),(local,q)):
                stats.score(cells,ts,qs,t,done,answer,routine,i-4*j,HORIZON)
        _,trans = transitions(ts,qs,calls,latencies)
        for k,r in trans.items():
            counters[k].update(r)
        details[uid] = [p,per_run(local),dict(trans['all'])]
    require(len(lengths)==25920 and len(details)==216,'denominator')
    return dict(raw=total(tables),validated=total(filtered),tables=tables,filtered=filtered,
                removed=changes,queued=len(wait),max_queue_ns=max(wait,default=0),
                timing_ns=[quantile(lengths,50),quantile(lengths,99),max(lengths)],
                transitions=counters,runs=details)


def compare_at(mode,old,truth,events):
    table = {offset:{m:{p:stats.blank() for p in PROFILES} for m in RULES} for offset in OFFSETS}
    changes = {m:{k:Counter() for k in GROUPS} for m in RULES}
    test = {m:{'test':stats.blank()} for m in RULES}
    alarms = {m:Counter() for m in RULES}
    pairs = defaultdict(lambda:defaultdict(list))
    detail = {}
    seen = set()
    for pos,((uid,log),(r,_,batch)) in enumerate(zip(old,events,strict=True)):
        part = 'r05' if pos<36 else 'r06'
        require(uid==r['run_id'] and (part,uid) not in seen,'run')
        seen.add((part,uid))
        p,ts,qs,routine = truth[part][uid]
        refs = visible(batch,r['events'],ts) if pos>=36 else None
        clock = schedule(log)
        local = {m:stats.blank() for m in RULES}
        seq = {m:[] for m in RULES}
        for i in range(len(log)):
            if i%4 and refs is None:
                continue
            t = START+STEP*i
            base = None
            valid,answers = [],[]
            for m in RULES:
                j,answer = choose(log,i,m)
                group = test[m] if refs is None else table[i%4][m]
                q,ok,mark = stats.score(group[p],ts,qs,t,clock[j],answer,routine,j-i,HORIZON,base)
                if m=='control':
                    base = mark
                if i%4==0:
                    seq[m].append((answer,clock[j]))
                    valid.append(ok)
                    answers.append(answer)
                    stats.score(local[m],ts,qs,t,clock[j],answer,routine,j-i,HORIZON)
            if refs is not None and not i%4 and refs[i//4] is not None:
                pairs[p,refs[i//4]][q].append((uid,i//4,routine,valid,answers))
        baseline = None
        if refs is not None:
            detail[uid] = {}
        for m,steps in seq.items():
            rec = per_run(local[m])
            if routine:
                alarms[m][part+'_n'] += 1
                alarms[m][part+'_fired'] += int(rec['routine_alert']>0)
            if refs is None:
                continue
            codes,at = map(list,zip(*steps))
            rows,tr = transitions(ts,qs,codes,at,baseline)
            if m=='control':
                baseline = rows
            for k,c in tr.items():
                changes[m][k].update(c)
            if m in ('control','entry34'):
                detail[uid][m] = [rec,dict(tr['all'])]
    require(len(seen)==252,'missing runs')
    summary = {str(i):{m:total(g) for m,g in v.items()} for i,v in table.items()}
    offsets = {m:[sum(all(table[i][m][p][q]['pass_both'] for i in OFFSETS)
                      for p in PROFILES) for q in range(6)] for m in RULES}
    return dict(totals=summary,stable=offsets,changes=changes,alarms=alarms,
                tables=table[0],runs=detail,matched=contrasts(pairs),
                r05={m:total(g) for m,g in test.items()},r05_tables=test)


def check_comparisons(results,mode,grid,previous):
    ref = grid['conditions'][mode]
    for m in ('control','follow'):
        for i,s in enumerate(('initial','plus50','plus100','plus150')):
            require(results['totals'][str(i)][m]==ref['totals'][s][m],'baseline totals')
        for k,left in [('total','all'),('switch34','q34'),('switch45','q45')]:
            require(all(results['changes'][m][left][f]==previous[mode][m][k][f] for f in
                        ('n','hit','paired','held','paired_held','no_opportunity')),'reference changes')
    for m in RULES:
        for i in range(4):
            t = results['totals'][str(i)]
            c = t[m]
            require(c['n']==216*(119 if i else 120) and
                    c['hit']==t['control']['hit']+c['gained']-c['lost'] and
                    c['wrong']==t['control']['wrong']+c['new_wrong']-c['removed_wrong'],'population')
        for k,v in results['changes'][m].items():
            b = results['changes']['control'][k]
            for f in ('hit','paired','held','paired_held'):
                require(v[f]==b[f]+v['gained_'+f]-v['lost_'+f],'paired transitions')


def run(folder,mode,timed):
    log = read(mode+'98_trace')
    pin = sha(HERE/(mode+'98_trace.json'))
    require(log['mode']==mode and log['selection']==PIN and
            pin==read(mode+'98_result')['trace'],'replay input')
    if timed:
        rows = observed(mode,pin)
        truth = records(folder,'r06')
        series = ((uid,v,*check_time(uid,v,row)) for (uid,v),row in
                  zip(log['runs'],rows,strict=True))
        result = live(series,truth)
        result['clock_sha256'] = sha(HERE/(mode+'100_trace.json'))
    else:
        truth = {s:records(folder,s) for s in ('r05','r06')}
        result = compare_at(mode,log['runs'],truth,streams(data(folder),mode))
        check_comparisons(result,mode,read('grid99_result'),read('changes99_result'))
    result['input_sha256'] = pin
    return result


if __name__=='__main__':
    folder,mode,kind,*args = sys.argv[1:]
    require(mode in MODES and kind in ('paired','online'),'mode')
    res = run(Path(folder),mode,kind=='online')
    stats.write(mode+'100_'+kind,res,args)
    if kind=='paired':
        print(mode,[(m,res['totals']['0'][m]['pass_both'],res['changes'][m]['q34']['hit']) for m in RULES])
    else:
        print(mode,res['raw']['pass_both'],res['transitions']['q34']['hit'])
