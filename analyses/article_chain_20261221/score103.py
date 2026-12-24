"""Paired retrospective analysis with receipt times, selections and labels separated."""
from collections import Counter,defaultdict
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score102 as r
import measure103 as b
from choose103 import select,RULES
from score102 import (stats, START, STEP, DUE, HORIZON, GRIDS, pack, sha, read,
                      require, guarded, compact, pending102)

CHECKS = ('raw','delay5','usable')
EXTRA = ('gained','lost','new_wrong','removed_wrong','masked','fixed','use_4_as_5',
         'use_5_as_4','equal_deadline','use_false_routine')
pool = r.s.paired.pool


def replay(log,times,m,digest=None,*,selector=select):
    rows = []
    bits = []
    for i in range(len(log)):
        k,q = selector(log,i,m)
        require(i<=k<=min(i+2,len(log)-1) and q in range(7),'selector')
        cut = START+i*STEP
        end = times[k]
        call = guarded(q,cut,end,k==len(log)-1)
        bits.append([k,q])
        rows.append((cut,end,call,k-i,q))
    if digest is not None:
        require(sha256(pack(bits)).hexdigest()==digest,'worker and prefix selector disagree')
    return rows


def old_inputs(root):
    trace = read('earlier103_trace')
    require(trace['archive']==b.earlier.PIN and len(trace['runs'])==72 and
            trace['files']=={k:sha(b.HERE/k) for k in b.FILES},'r04 inputs')
    records = b.earlier.read(root)
    b.earlier.verify(records,root)
    for (saved,hashes),record in zip(trace['runs'],records,strict=True):
        require(len(saved)==b.TICKS and set(hashes)==set(RULES),'r04 scope')
        times,log = [],[]
        free = 0
        for i,(parsed,total,*scores) in enumerate(saved):
            require(type(parsed) is int and type(total) is int and 0<parsed<=total,'bad timer')
            b.check_scores(scores)
            free = max(START+i*STEP,free)+total
            times.append(free)
            log.append([0]*3+scores[:2]+[0]*16+scores[2:])
        outputs = {m:replay(log,times,m,hashes[m]) for m in RULES}
        yield 'r04',record['run_id'],'all',*stats.reference(record),record['scenario']==0,outputs,None


def inputs(root,cond):
    rows,pin = r.check_reference(cond)
    trace = read(cond+'102_clock')
    require(trace['condition']==cond and trace['prior']==pin and
            sha(b.HERE/(cond+'102_clock.json'))==read('measured102_result')['details'][cond]['trace'],
            'reference times')
    refs = {tag:r.s.records(root,tag) for tag in ('r05','r06')}
    seen = set()
    for j,((uid,log),(u,raw,digests),(record,_,events)) in enumerate(zip(
            rows,trace['runs'],stats.streams(stats.data(root),cond),strict=True)):
        part = 'r05' if j<36 else 'r06'
        require(uid==u==record['run_id'] and (part,uid) not in seen,'record')
        seen.add((part,uid))
        times = r.clock(raw)
        outputs = {m:replay(log,[x[2] for x in times],m) for m in RULES}
        for m in r.LIVE:
            require(outputs[m]==r.series(log,times,m,digests[m]),'reference changed')
        profile,ts,qs,normal = refs[part][uid]
        links = stats.visible(events,record['events'],ts) if part=='r06' else None
        yield part,uid,profile,ts,qs,normal,outputs,links
    require(len(seen)==252,'scope coverage')


def totals(cells):
    c = stats.finish(cells)
    return dict(compact(c),**{k:c[k] for k in EXTRA})


def score(stream,part,*,methods=RULES):
    old = part=='r04'
    stop = b.END if old else HORIZON
    require(len(methods)==len(set(methods))==len(stats.PAIRED) and methods[0]=='agree',
            'incorrect slots')
    buckets = {m:{name:[defaultdict(stats.blank) for _ in GRIDS] for name in CHECKS}
               for m in methods}
    shifts = {m:{s:{k:Counter() for k in r.TRANS} for s in pending102.SCHEDULES} for m in methods}
    matched = defaultdict(lambda:defaultdict(list))
    for tag,uid,pr,ts,qs,normal,outputs,refs in stream:
        if tag!=part:
            continue
        require(set(outputs)==set(methods),'missing method')
        for m,rows in outputs.items():
            for name,step in pending102.SCHEDULES.items():
                target = shifts[m][name]
                for pair,_,c in pending102.analyze(ts,qs,[row[:4] for row in rows[::step]],stop):
                    target['all'].update(c)
                    if pair in r.TRANS:
                        target[pair].update(c)
        for i in range(len(outputs['agree'])):
            g = i%4
            base = None
            good,selected = [],[]
            for m in methods:
                cut,end,call,off,q = outputs[m][i]
                rows = buckets[m]
                cells=rows['raw'][g][pr]
                target,ok,label = stats.score(cells,ts,qs,cut,end,q,normal,off,stop,base)
                if m=='agree':
                    base = label
                cells[target]['equal_deadline'] += end==cut+DUE
                stats.score(rows['delay5'][g][pr],ts,qs,cut,end+5000000,q,normal,off,stop)
                stats.score(rows['usable'][g][pr],ts,qs,cut,end,call,normal,off,stop)
                if not g:
                    good.append(ok)
                    selected.append(q)
            if not g and refs is not None and refs[i//4] is not None:
                matched[pr,refs[i//4]][target].append((uid,i//4,normal,good,selected))
    result = {}
    comparison = stats.matches(matched) if matched else {}
    for j,m in enumerate(methods):
        v = {}
        for k,grids in buckets[m].items():
            failures,per_grid,by_phase = [],[],[]
            for g,d in enumerate(grids):
                per_grid.append(pool(totals(cells) for cells in d.values()))
                phases = []
                for q in range(6):
                    classes = []
                    for profile,cells in d.items():
                        c = cells[q]
                        if not c['pass_both']:
                            failures.append([profile,q,g*50,compact(c)])
                        classes.append(c)
                    phases.append(compact(pool(classes)))
                by_phase.append(phases)
            stable = [sum(all(grid[profile][q]['pass_both'] for grid in grids)
                          for profile in grids[0]) for q in range(6)]
            require(sum(c['n'] for c in per_grid)=={'r04':25704,'r05':17172,'r06':103032}[part],
                    'request coverage')
            v[k] = dict(grids=per_grid,phase=by_phase,stable=stable,failures=failures)
        for g,c in enumerate(v['raw']['grids']):
            baseline = v['raw']['grids'][g] if j==0 else result['agree']['views']['raw']['grids'][g]
            require(c['hit']==baseline['hit']+c['gained']-c['lost']
                    and c['wrong']==baseline['wrong']+c['new_wrong']-c['removed_wrong'],'balance')
        result[m] = dict(views=v,transitions=shifts[m],matched={
            k:dict(n=row['pairs'],**row['outcomes'][stats.PAIRED[j]]) for k,row in comparison.items()})
    return result


def summarize(details,tag,*,methods=RULES,original=True):
    total = {}
    for m in methods:
        rows = [d[tag][m] for d in details.values()]
        shifts = {s:{k:pool(x['transitions'][s][k] for x in rows) for k in r.TRANS}
                  for s in pending102.SCHEDULES}
        matches = {k:pool(x['matched'][k] for x in rows) for k in rows[0]['matched']}
        views = {}
        for key in CHECKS:
            v = [x['views'][key] for x in rows]
            views[key] = dict(grids=[pool(x['grids'][g] for x in v) for g in GRIDS],
                              stable=[sum(x['stable'][q] for x in v) for q in range(6)],
                              failures=[[k,*f[:3]] for k,x in zip(details,v,strict=True) for f in x['failures']])
        item = dict(views=views,transitions=shifts,matched=matches)
        if tag=='r06' and original:
            require(shifts['initial']['all']['n']==15564 and matches['q0_q3']['n']==6806,'scope')
            if m in r.LIVE:
                baseline = read('measured102_result')['totals'][m]
                require(shifts==baseline['transitions'] and matches==baseline['matched'],'paired control')
                for k,v in views.items():
                    old=baseline['views'][k]
                    require(v['stable']==old['stable'] and all(
                        all(x[key]==a for key,a in ref.items())
                        for x,ref in zip(v['grids'],old['grids'],strict=True)),'control changed')
        total[m] = item
    return total


def run(root,cond):
    if cond=='earlier':
        return dict(r04=score(old_inputs(root),'r04'),trace=sha(b.TRACE))
    if cond=='total':
        details = {c:read(c+'103_result') for c in r.CONDITIONS}
        require(all(v['trace']==sha(b.HERE/(k+'102_clock.json')) for k,v in details.items()),'stale')
        return {part:summarize(details,part) for part in ('r05','r06')}
    require(cond in r.CONDITIONS,'mode')
    all_rows = list(inputs(root,cond))
    result = {part:score(all_rows,part) for part in ('r05','r06')}
    return dict(result,trace=sha(b.HERE/(cond+'102_clock.json')))


if __name__=='__main__':
    folder,name,*flags = sys.argv[1:]
    result = run(Path(folder),name)
    stats.write(name+'103_result',result,flags)
    for m,a in result.get('r06',result.get('r04')).items():
        v=a['views']['raw']
        print(name,m,[x['pass_both'] for x in v['grids']],sum(v['stable']),v['grids'][0]['hit'])
