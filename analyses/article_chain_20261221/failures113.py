"""Account for failed cells under burst loss without providing the truth to any rule."""
from bisect import bisect_left, bisect_right
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from score113 import replay,rows_for,s,stats,read,require
from opportunity103 import ns
from ownership108 import compatibility, direct


def bucket(ts,qs,cut,at,actual):
    i=(bisect_right(ts,at) if actual else bisect_left(ts,cut))-1
    require(i>=0,'unlabelled')
    return qs[i],ts[i],min(ts[i+1],s.STOP) if i+1<len(ts) else s.STOP


def available(events,left,right,used):
    if left>=used:
        return 'later_interval'
    # Ties at the right boundary of the input are not yet observed.
    j=bisect_left(events,(used,))-1
    while j>=0 and events[j][0]>=left:
        if left<=events[j][1]<right:
            return 'observed'
        j-=1
    return 'no_arrival'


def identity(e):
    return ns(e['occurred_s']),e['method'],e['status'],e['bytes']


def witnesses(record,events):
    """Audit only. The identity join and return log are not observation inputs."""
    primary=direct(record)
    if not primary:
        return []
    roles=compatibility(primary,record['clients'])
    http=[e for e in record['events'] if e['source']=='http']
    require(len({identity(e) for e in http})==len(http),'nonunique HTTP clock')
    delivered={identity(e):ns(e['received_s']) for e in events if e['source']=='http'}
    return [(identity(e)[0],delivered.get(identity(e)),roles[i][0])
            for i,e in primary.items()]


def role_cell(journal,left,right,used):
    in_span=[(at,role) for t,at,role in journal if left<=t<min(right,used)]
    seen={role for at,role in in_span if at is not None and at<used}
    if 'agent' in seen:
        return 'agent_and_routine' if 'legit' in seen else 'agent'
    if 'ambiguous' in seen:
        return 'ambiguous'
    if 'legit' in seen:
        return 'only_routine'
    return 'no_direct'


def collect(out, failed, record, events, calls, rows, journal):
    ts,qs=stats.reference(record)
    inputs=sorted((ns(e['received_s']),ns(e['occurred_s'])) for e in events)
    for i,(cut,at,_,off,q) in enumerate(calls):
        for actual in (False,True):
            if actual and at>=s.STOP:
                continue
            truth,left,right=bucket(ts,qs,cut,at,actual)
            cell=(record['profile'],truth,(i%4)*50)
            if cell not in failed:
                continue
            data=out['/'.join(map(str,cell))]['receipt' if actual else 'request']
            before=(at<=cut+s.DUE and (actual or at<right))
            state='unknown' if q==6 else 'wrong' if q!=truth else 'hit' if before else 'late'
            used=cut+off*50_000_000
            category=available(inputs,left,right,used)
            data['n']+=1
            data[state]+=1
            data[state+'_'+category]+=1
            data[state+'_unscored']+=int(rows[i+off][5]<0)
            data[state+'_crossed']+=int(bisect_left(ts,cut)!=bisect_right(ts,at))
            if state in ('wrong','unknown'):
                data[state+'_direct_'+role_cell(journal,left,right,used)]+=1
            if state=='wrong':
                data['as_q'+str(q)]+=1


def compute(root):
    name='bursts113'
    check=read('new113_result')[name]['results']
    staged=[]
    for r,events,rows,pins in rows_for(root,name):
        staged.append((r,events,replay(name,events,rows,pins),rows))
    require(len(staged)==216,'streams')
    witnesses_by_task={r['run_id']:witnesses(r,events) for r,events,_,_ in staged}
    result={}
    for m in ('confirm','continuity','prior'):
        failed={tuple(row[:3]):row[3:] for row in check[m]['total']['failed']}
        out={'/'.join(map(str,k)):dict(request=Counter(),receipt=Counter()) for k in failed}
        for rec,events,calls,rows in staged:
            collect(out,failed,rec,events,calls[m],rows,witnesses_by_task[rec['run_id']])
        for k,expected in failed.items():
            pair=out['/'.join(map(str,k))]
            require([v[item] for v in pair.values() for item in ('n','hit','wrong')]==expected,'cell totals')
            for data in pair.values():
                require(sum(data[key] for key in ('unknown','hit','late','wrong'))==data['n'],'accounting')
                for outcome in ('wrong','unknown'):
                    require(sum(n for k,n in data.items() if k.startswith(outcome+'_direct_'))
                            ==data[outcome],'role distribution')
                data['need_hits']=max(0,(4*data['n']+4)//5-data['hit'])
                data['excess_wrong']=max(0,data['wrong']-data['n']//20)
        result[m]=out
    return result


if __name__=='__main__':
    folder,*options=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        report=compute(Path(folder))
    stats.write('attribution113_result',report,options)
