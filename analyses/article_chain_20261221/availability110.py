"""Which intervals supplied evidence at the last cut before an incorrect q5 receipt?"""
from bisect import bisect_right
from collections import Counter
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from error110 import timelines, s, sha, stats, read, p, require, HERE
from opportunity103 import availability, prefixes, present_at_return
from verify109 import reconstruct, ordered


def label(events,keep,ref,k,sample):
    t,end,_,shift,q=sample
    ts,qs=ref
    index=bisect_right(ts,end)-1
    if end>=s.STOP or qs[index]!=5 or q in (5,6):
        return ()
    start=ts[index]
    cut=t+shift*p.STEP
    results=['all']
    latest=[]
    for mode in ('split','conflict'):
        a=keep[mode][k][0]
        b,_,i=keep[mode][k+shift]
        category=availability(start,t,cut,a,b)
        results.append(mode+'_'+category)
        latest.append(category)
        if mode=='conflict':
            now=present_at_return(events[mode],i,start,end)
            if category in ('starts_after_prefix','no_event'):
                results.append('new_before_return' if now else 'nothing_before_return')
    if latest[0] in ('during_wait','by_request') and latest[1]=='no_event':
        results.append('all_current_lost')
    return results


def audit(folder):
    blob='barrier110_trace'
    require(sha(HERE/(blob+'.json'))==read('barrier110_result')['trace'],'trace')
    saved=read(blob)['runs']
    errors=read('error110_result')
    result={m:[Counter() for _ in range(4)] for m in p.METHODS}
    for i,(pair,row) in enumerate(zip(ordered(folder),saved,strict=True)):
        if pair[0]['profile']!='slower_agent':
            continue
        require(i==row[0],'scope')
        streams,_,_=reconstruct(pair,i)
        for j,r in enumerate(pair):
            ref=stats.reference(r)
            events={name:streams[name][j] for name in ('split','conflict')}
            keep={m:prefixes(ev,p.DENSE) for m,ev in events.items()}
            for m,table in result.items():
                for k,sample in enumerate(timelines(row,j,m)):
                    table[k%4].update(label(events,keep,ref,k,sample))
    for m,table in result.items():
        for k,r in enumerate(table):
            require(r['all']==errors[m][k]['wrong'] and
                    r['new_before_return']+r['nothing_before_return']==
                    r['conflict_no_event']+r['conflict_starts_after_prefix'],'unaccounted')
    return result


if __name__=='__main__':
    root,*flags=sys.argv[1:]
    result=audit(Path(root))
    for m,rows in result.items():
        print(m,sum(rows,Counter()))
    stats.write('availability110_result',result,flags)
