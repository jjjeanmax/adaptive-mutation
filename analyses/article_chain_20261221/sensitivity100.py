"""Additional measured comparison, plus counterfactual delays and schedule shifts."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score100 as audit
from score100 import (START, STEP, MODES, HERE, PIN, HORIZON, PROFILES, choose, records, timing,
                      read, require, sha, stats, total, live)
from agree100 import FILES, receipt

OPTIONS = ('actual','parsed','delay1','delay5','delay10','plus50','plus100','plus150')


def replay(log,rows):
    """Arrival after parsing and after all local checks share the same service queue."""
    replies,busy = timing(rows,[choose(log,j,'agree') for j in range(0,len(log),4)])
    clock = []
    end = 0
    for i,(_,duration,_) in enumerate(rows):
        end = receipt(i+4,end,duration)
        clock.append(end)
    require(all(clock[i]==done for i,q,parsed,done in replies),'completion time')
    return replies,busy,clock


def inspect(mode,truth):
    trace = read(mode+'100_agree')
    old = read(mode+'98_trace')
    digest = sha(HERE/(mode+'98_trace.json'))
    require(trace['mode']==old['mode']==mode and trace['prior']==digest==read(mode+'98_result')['trace']
            and trace['model']==old['selection']==PIN and trace['files']=={s:sha(HERE/s) for s in FILES}
            and len(trace['runs'])==252,'source')
    tables = {name:{p:stats.blank() for p in PROFILES} for name in OPTIONS}
    latencies = {'parsed':[],'actual':[]}
    held = stats.blank()
    series = []
    for pos,((uid,log),(other,raw)) in enumerate(zip(old['runs'],trace['runs'],strict=True)):
        require(uid==other,'different run')
        replies,busy,clock = replay(log,raw)
        series.append((uid,log,replies,busy))
        part = 'r05' if pos<36 else 'r06'
        p,ts,qs,routine = truth[part][uid]
        for j,(i,q,parsed,done) in enumerate(replies):
            t = START*(j+1)
            if pos<36:
                stats.score(held,ts,qs,t,done,q,routine,i-4*j,HORIZON)
                continue
            latencies['parsed'].append(parsed-t)
            latencies['actual'].append(done-t)
            for name,end in [('parsed',parsed),('actual',done)]+[
                    ('delay'+str(extra),done+extra*1_000_000) for extra in (1,5,10)]:
                stats.score(tables[name][p],ts,qs,t,end,q,routine,i-4*j,HORIZON)
            for shift in range(1,4):
                at = j*4+shift
                if at<len(log):
                    k,value = choose(log,at,'agree')
                    name = 'plus'+str(shift*50)
                    stats.score(tables[name][p],ts,qs,t+shift*STEP,clock[k],value,routine,k-at,HORIZON)
    observed = live(series,truth['r06'])
    summary = {k:total(tb) for k,tb in tables.items()}
    for k,t in summary.items():
        require(t['n']==216*(119 if k.startswith('plus') else 120),'schedule')
    require(observed['raw']==summary['actual'] and observed['tables']==tables['actual'],'overall')
    stable = {group:[sum(all(tables[name][p][q]['pass_both'] for name in names) for p in PROFILES)
                     for q in range(6)] for group,names in [
                     ('grids',('actual','plus50','plus100','plus150')),('all',OPTIONS)]}
    times = {k:[audit.quantile(items,50),audit.quantile(items,99),max(items)]
             for k,items in latencies.items()}
    return dict(trace=sha(HERE/(mode+'100_agree.json')),source=digest,
                counts=summary,stable=stable,tables=tables,online=observed,
                times_ns=times,held=stats.finish(held),held_by_phase=held)


if __name__=='__main__':
    folder,condition,*args = sys.argv[1:]
    require(condition in MODES,'mode')
    result = inspect(condition,{s:records(Path(folder),s) for s in ('r05','r06')})
    stats.write(condition+'100_sensitivity',result,args)
    print(condition,[v['pass_both'] for v in result['counts'].values()],result['stable'])
