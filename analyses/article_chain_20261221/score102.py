"""Compare passive request/receipt states without exposing any labels to a selector."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score101 as s
import measure102 as bench
import pending102
from score101 import (HERE, START, STEP, DUE, HORIZON, PROFILES, GRIDS, CONDITIONS, stats,
                      check_reference, read, require, guarded, compact, clock, pack, sha)
from pair102 import choose, RULES

TRANS = ('all','q34','q45')
FIELDS = ('gained','lost','new_wrong','removed_wrong','earlier','later','different',
          'same_code_earlier','offset0','offset1','offset2','wrong_after_switch',
          'early_wrong_as_4','late_4_to_5')
VIEWS = ('raw','delay5','usable')
LIVE = bench.MODES


def series(log, times, mode, digest=None):
    """The measured file seals the decisions before timing and label analysis."""
    received, raw = [], []
    for i in range(len(log)):
        k,q = choose(log,i,mode)
        require(i <= k <= min(i+2,len(log)-1) and q in range(7),'invalid lag or code')
        cut = START + i*STEP
        _,check,end,_ = times[k]
        yes = guarded(q,cut,check,k==len(log)-1)
        raw.append([k,q,yes])
        received.append((cut,end,guarded(yes,cut,end,False),k-i,q))
    if digest is not None:
        require(sha256(pack(raw)).hexdigest()==digest,'worker and replay disagree')
    return received


def switch(counters,rows,ts,qs):
    decisions = [r[:4] for r in rows]
    for name,step in pending102.SCHEDULES.items():
        bucket = counters[name]
        for pair,_,c in pending102.analyze(ts,qs,decisions[::step]):
            bucket['all'].update(c)
            if pair in TRANS:
                bucket[pair].update(c)


def views(table):
    totals,stable,failures,phase = [],[],[],[]
    for g,grid in enumerate(table):
        all_counts = Counter()
        classes = [Counter() for _ in range(6)]
        for p,cells in grid.items():
            all_counts.update(stats.finish(cells))
            for q,c in enumerate(cells):
                classes[q].update(c)
                if not c['pass_both']:
                    failures.append([g*50,p,q,compact(c)])
        require(all_counts['n']==216*(119 if g else 120),'grid coverage')
        phase.append([compact(c) for c in classes])
        totals.append(compact(all_counts))
    for q in range(6):
        stable.append(sum(all(grid[p][q]['pass_both'] for grid in table) for p in PROFILES))
    return dict(totals=totals,failures=failures,stable=stable,phase=phase)


def condition(mode,root,live):
    methods = LIVE if live else RULES
    tag = '102' if live else '101'
    archive = stats.data(root)
    truth = {p:s.records(root,p) for p in ('r05','r06')}
    logrows,pin = check_reference(mode)
    trace = read(mode+tag+'_clock')
    digest = sha(HERE/(mode+tag+'_clock.json'))
    previous = read('score101_result')['details'][mode]
    require(trace['prior']==pin and trace['condition']==mode and trace['models']==s.PIN and
            trace['files']=={k:sha(HERE/k) for k in (bench.FILES if live else s.FILES)} and
            (live or digest==previous['trace']),'wrong inputs')
    blank = lambda:[{p:stats.blank() for p in PROFILES} for g in GRIDS]
    tables = {m:{k:blank() for k in VIEWS} for m in methods}
    held = {m:[stats.blank() for _ in GRIDS] for m in methods}
    shifts = {m:{label:{k:Counter() for k in TRANS} for label in ('initial','dense')} for m in methods}
    paired = defaultdict(lambda:defaultdict(list))
    alerts = {m:[set() for _ in GRIDS] for m in methods}
    diff = {m:[Counter() for _ in GRIDS] for m in methods}
    lag = {m:[] for m in methods}
    seen = set()
    queue = []
    for idx,((uid,log),(other,raw,hashes),(run,_,batch)) in enumerate(zip(
            logrows,trace['runs'],stats.streams(archive,mode),strict=True)):
        part = 'r05' if idx<36 else 'r06'
        require(uid==other==run['run_id'] and (part,uid) not in seen and len(log)==477,'run')
        seen.add((part,uid))
        profile,ts,qs,normal = truth[part][uid]
        times = clock(raw)
        outputs = {m:series(log,times,m,hashes[m] if live or m=='agree' else None) for m in methods}
        if part=='r05':
            for m,rows in outputs.items():
                for i,(cut,end,call,off,q) in enumerate(rows):
                    stats.score(held[m][i%4],ts,qs,cut,end,q,normal,off,HORIZON)
            continue
        queue.extend(t[3] for t in times if t[3])
        refs = stats.visible(batch,run['events'],ts)
        for m,rows in outputs.items():
            switch(shifts[m],rows,ts,qs)
        for i in range(len(log)):
            g = i%4
            base = None
            good,answers = [], []
            for m,rows in outputs.items():
                cut,end,call,off,q = rows[i]
                all_cells = tables[m]
                target,ok,label = stats.score(all_cells['raw'][g][profile],ts,qs,cut,end,
                                                q,normal,off,HORIZON,base)
                if m=='agree':
                    base = label
                    lag0,code0 = off,q
                c = diff[m][g]
                c['earlier'] += off<lag0
                c['later'] += off>lag0
                c['different'] += code0!=q
                c['same_code_earlier'] += off<lag0 and code0==q
                if end<HORIZON and q!=6:
                    actual = qs[stats.bisect_right(ts,end)-1]
                    c['wrong_after_switch'] += target!=actual and q!=actual
                    c['early_wrong_as_4'] += q==4 and actual==5
                    c['late_4_to_5'] += q==4 and target==4 and actual==5
                if not g:
                    good.append(ok)
                    answers.append(q)
                stats.score(all_cells['delay5'][g][profile],ts,qs,cut,end+5_000_000,
                            q,normal,off,HORIZON)
                stats.score(all_cells['usable'][g][profile],ts,qs,cut,end,call,normal,off,HORIZON)
                if normal and call not in (0,6) and end<HORIZON:
                    alerts[m][g].add(uid)
                lag[m].append(end-cut)
            if not g and refs[i//4] is not None:
                # The matching routine has six slots. Unused slots duplicate the
                # reference and are dropped before publishing a two-method run.
                while len(good)<6:
                    good.append(good[0])
                    answers.append(answers[0])
                paired[profile,refs[i//4]][target].append((uid,i//4,normal,good,answers))
    require(seen=={(p,u) for p,items in truth.items() for u in items},'missing archive rows')
    matches = stats.matches(paired)
    results = {}
    for j,m in enumerate(methods):
        v = {k:views(table) for k,table in tables[m].items()}
        for g in GRIDS:
            for c in tables[m]['raw'][g].values():
                diff[m][g].update({k:sum(r[k] for r in c) for k in FIELDS[:4]+FIELDS[8:11]})
            require(not diff[m][g]['later'],'acceleration caused a later reply')
            base = v['raw']['totals'][g]
            require(base['hit']==results.get('agree',dict(views=v))['views']['raw']['totals'][g]['hit']
                    +diff[m][g]['gained']-diff[m][g]['lost'],'unbalanced changes')
        for label,groups in shifts[m].items():
            for row in groups.values():
                pending102.validate(row)
            require(groups['all']['n']==2594,'transition coverage')
        first = [compact(stats.finish(c)) for c in held[m]]
        if m=='agree' and not live:
            expected = previous['methods'][m]
            require(all(v[k]==expected['views'][k] for k in VIEWS) and first==expected['held'],
                    'control changed')
        results[m] = dict(views=v,change=diff[m],transitions=shifts[m],r05=first,
            latency_ns=[s.quantile(lag[m],50),s.quantile(lag[m],99),max(lag[m])],
            matched={k:dict(n=row['pairs'],**row['outcomes'][stats.PAIRED[j]])
                     for k,row in matches.items()})
    return dict(methods=results,trace=digest,busy=len(queue),max_busy_ns=max(queue,default=0)),alerts

def run(root,live):
    details, alerts = {}, []
    methods = LIVE if live else RULES
    for mode in CONDITIONS:
        details[mode], alarm = condition(mode,root,live)
        alerts.append(alarm)
        print(mode,'verified',flush=True)
    total = {}
    for m in methods:
        rows = [r['methods'][m] for r in details.values()]
        pool = s.paired.pool
        def combined(label):
            views = [r['views'][label] for r in rows]
            return dict(grids=[pool(v['totals'][g] for v in views) for g in GRIDS],
                        stable=[sum(v['stable'][q] for v in views) for q in range(6)],
                        failures=[[mode,g,p,q] for mode,v in zip(CONDITIONS,views,strict=True)
                                  for g,p,q,c in v['failures']])
        item = dict(views={k:combined(k) for k in VIEWS},
                    change=[pool(r['change'][g] for r in rows) for g in GRIDS],
                    r05=[pool(r['r05'][g] for r in rows) for g in GRIDS],
                    transitions={k:{p:pool(r['transitions'][k][p] for r in rows) for p in TRANS}
                                 for k in ('initial','dense')},
                    alerts=[dict(records=len(set.union(*(a[m][g] for a in alerts))),
                                 replays=sum(len(a[m][g]) for a in alerts)) for g in GRIDS],
                    matched={k:pool(r['matched'][k] for r in rows) for k in rows[0]['matched']})
        require(sum(x['n'] for x in item['r05'])==103032 and
                sum(x['n'] for x in item['views']['raw']['grids'])==618192,'sample count')
        for k,r in item['matched'].items():
            require(r['n']=={'q0_q3':6806,'q0_q5':1478,'q3_q5':1212,'q4_q5':1149}[k]
                    and r['delta_min']<=r['delta']<=r['delta_max']
                    and r['delta']==r['gained']-r['lost'],'matched pairs')
        if not live and m=='agree':
            ref = read('pending102_result')['methods']['agree']['schedules']
            require(all(item['transitions'][k][p]==ref[k][p] for k in ref for p in TRANS),
                    'transition method mismatch')
        total[m] = item
    return dict(details=details,totals=total)


if __name__=='__main__':
    folder,source,*args = sys.argv[1:]
    require(source in ('common','measured'),'clock required')
    result = run(Path(folder),source=='measured')
    stats.write(source+'102_result',result,args)
    for m,row in result['totals'].items():
        v = row['views']['raw']
        print(m,[g['pass_both'] for g in v['grids']],sum(v['stable']),
              row['transitions']['dense']['all']['strict_pair'],row['matched']['q0_q3']['both'])
