"""Grid sensitivity with a fixed worker clock. No class labels enter the selection step."""
from collections import Counter
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score99 as stats
from refresh99 import select, STEP
from vote99 import vote
from audit98 import records
from score98 import MODES, START, HORIZON, PROFILES, read, require, schedule

NAMES = ('control','late_extra','follow')
GRIDS = ('initial','common','plus50','plus100','plus150')


def follow(before, codes, onset):
    latest = codes[-1]
    active = set(codes)-{6}
    if 4 in active:
        return vote('late_extra',before,codes,onset)
    if 3 in active:
        if len(active)>1:
            return 6
        if len(codes)==1:
            return None
        if len(codes)==2:
            return 3 if latest==onset==3 else None
        return 3 if codes[-2:]==[3,3] else 6
    if len(codes)==3 and latest==0 and active=={0} and onset==6 and set(before)<={0,6}:
        return 0
    return vote('late_extra',before,codes,onset)


def choose(log,i,name):
    seq = []
    for j in range(i,min(i+3,len(log))):
        seq.append(log[j][3])
        onset = log[j][4]
        history = [v[3] for v in log[max(0,j-4):j]]
        if name=='control':
            call = select(0,history,seq,onset)
        elif name=='late_extra':
            call = vote(name,history,seq,onset)
        elif name=='follow':
            call = follow(history,seq,onset)
        else:
            raise ValueError('method')
        if call is not None:
            return j,call
    return len(log)-1,6


def group():
    return {p:{m:stats.blank() for m in NAMES} for p in PROFILES}


def replay(log,ts,qs,routine,tables):
    clock = schedule(log)
    for i in range(len(log)):
        index = 0 if i%4==0 else i%4+1
        g = GRIDS[index]
        t = START+STEP*i
        base = None
        for m in NAMES:
            j,call = choose(log,i,m)
            mark = stats.score(tables[g][m],ts,qs,t,clock[j],call,routine,j-i,HORIZON,base)[2]
            if g=='initial' and i<len(log)-1:
                stats.score(tables['common'][m],ts,qs,t,clock[j],call,routine,j-i,HORIZON,base)
            if m=='control':
                base = mark


def analyze(mode,truth,control,voted):
    prior = read(mode+'98_trace')
    digest = stats.sha(stats.HERE/(mode+'98_trace.json'))
    require(digest==control['trace']==voted['trace'] and prior['mode']==mode,'trace')
    tables = {g:group() for g in GRIDS}
    seen = set()
    for uid,log in prior['runs'][36:]:
        require(uid not in seen,'duplicate')
        seen.add(uid)
        p,ts,qs,routine = truth[uid]
        replay(log,ts,qs,routine,{g:arr[p] for g,arr in tables.items()})
    require(seen==set(truth),'r06')
    for p in PROFILES:
        for m,ref in [('control',control),('late_extra',voted)]:
            stats.validate(tables['initial'][p][m],ref['profiles'][p][m])
    totals = {}
    for g,profiles in tables.items():
        counts = {m:Counter() for m in NAMES}
        for p,methods in profiles.items():
            for m,table in methods.items():
                counts[m].update(stats.finish(table))
        for m,c in counts.items():
            baseline = counts['control']
            require(c['n']==216*(120 if g=='initial' else 119) and
                    c['hit']==baseline['hit']+c['gained']-c['lost'] and
                    c['wrong']==baseline['wrong']+c['new_wrong']-c['removed_wrong'],'population')
        totals[g] = counts
    return dict(trace=digest,grids=tables,totals=totals)


def summarize(results):
    totals = {g:{m:Counter() for m in NAMES} for g in GRIDS}
    summary = {m:{k:Counter() for k in ('all','equal_length','failed')} for m in NAMES}
    for data in results.values():
        for g in GRIDS:
            for m,c in data['totals'][g].items():
                totals[g][m].update(c)
        for p in PROFILES:
            for m in NAMES:
                for q in range(6):
                    passed = {g:data['grids'][g][p][m][q]['pass_both'] for g in GRIDS}
                    summary[m]['all'][q] += int(all(v for g,v in passed.items() if g!='common'))
                    summary[m]['equal_length'][q] += int(all(v for g,v in passed.items() if g!='initial'))
                    summary[m]['failed'][q] += int(not passed['initial'])
    return totals,{m:{k:[c[q] for q in range(6)] for k,c in d.items()} for m,d in summary.items()}


if __name__=='__main__':
    folder,*args = sys.argv[1:]
    truth = records(Path(folder),'r06')
    old = read('score99_result')['r06']
    votes = read('vote99_result')['r06']
    results = {m:analyze(m,truth,old[m],votes[m]) for m in MODES}
    totals,summary = summarize(results)
    stats.write('grid99_result',dict(conditions=results,totals=totals,summary=summary),args)
    for m in NAMES:
        print(m,[totals[g][m]['pass_both'] for g in GRIDS],summary[m])
