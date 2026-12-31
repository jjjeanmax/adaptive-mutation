"""Join predeclared activity estimates to separate, anonymous process timings."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from forecast412 import (HERE, Counter, json, pairwise, DAY, DELAYS, NAMES, rows, pairs, ms,
                         predictions, forecast, mixed, record, check, RUNNING, UNCERTAIN)
from collections import defaultdict
from statistics import median


def replicate(data):
    groups=Counter()
    for a,b in pairwise(data):
        if (a['reply']!=b['reply'] or a['tool']!='Bash' or b['tool']!='Bash'
                or any(r['background'] or r['does']=='never ran' or not r['answered_s']
                       or not r['started_s'] for r in (a,b))):
            continue
        groups['plain']+=1
        if ms(b,'written')>=ms(a,'answered'):
            continue
        groups['queued']+=1
        tag='overlap' if ms(b,'started')<ms(a,'answered') else 'wait'
        groups[tag]+=1
        if b['chat']!=a['chat']:
            groups['cross']+=1
        if a['process_ended_s'] and b['process_started_s']:
            groups[tag+'_measured']+=1
            if ms(b,'process_started')<ms(a,'process_ended'):
                groups[tag+'_early']+=1
                if ms(a,'process_started')<ms(b,'process_ended'):
                    groups[tag+'_overlap']+=1
    return groups


def windows(rec,single):
    out={}
    for subset in ('first','later','nextday_first','nextday_later'):
        vals=[r for r in rec if r['tool']=='Bash' and not r['background']
              and (r['place']=='1')==subset.endswith('first')
              and (not subset.startswith('nextday') or r['day']==DAY)]
        z=Counter(n=len(vals))
        for r in vals:
            for field in ('started','process_started'):
                v=ms(r,field)
                if v is not None:
                    z[field]+=1
                    for d in DELAYS:
                        z[field+'_'+str(d)]+=int(v-ms(r,'written')>d and d<250)
        out[subset]=z
    start=[int(r['start_ms']) for r in single if r['start_ms']]
    lead=[int(r['hook_before_ms']) for r in single if r['start_ms']]
    out['solo']=dict(n=len(single), timed=len(start),median_ms=median(start),
                     hook_median_ms=median(lead),
                     after_hook={str(d):sum(y>d and x+d<250 for x,y in zip(lead,start))
                                 for d in DELAYS},
                     from_written={str(d):sum(x+y>d and d<250 for x,y in zip(lead,start))
                                   for d in DELAYS})
    return out


def evaluate(data,solo):
    registered=json.loads((HERE/'seal412.json').read_bytes())
    check(registered==forecast(data))
    lag=registered['lag95_ms']
    earlier={r['chat'] for r in data if r['day']<DAY}
    stats=defaultdict(Counter)
    tables=defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    sets=defaultdict(set)
    perchat=defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    for i,a,b in pairs(data):
        which=['training'] if b['day']<DAY else ['last','seen' if b['chat'] in earlier else 'new']
        aa,ab,ba,bb=[ms(r,k) for r in (a,b) for k in ('process_started','process_ended')]
        chat=b['chat']
        for cohort in which:
            sets[cohort].add(chat)
            stats[cohort]['pairs']+=1
            stats[cohort]['never']+=int(any(r['does']=='never ran' for r in (a,b)))
            stats[cohort]['no_A']+=int(aa is None)
            stats[cohort]['no_B']+=int(ba is None)
            stats[cohort]['notice_and_A']+=int(aa is not None and bool(a['started_s']))
        if None in (aa,ab,ba,bb):
            continue
        check(aa<=ab and ba<=bb)
        for group in which:
            sets[group+'_meter'].add(chat)
            stats[group]['timed']+=1
        if which==['training']:
            continue
        for d in DELAYS:
            t=ms(b,'written')+d
            active=aa<=t<ab
            label='active' if active else 'idle'
            before=t<ba and d<250
            early=before and bool(b['started_s']) and t<ms(b,'started')
            interior=min(abs(t-j) for j in (aa,ab,ba))>1
            values=predictions(i,a,b,lag,d)
            cohorts=['new','new_margin'] if 'new' in which and interior else which[1:]
            for group in ['last',*cohorts]:
                tag=group+'/'+str(d)
                for name,p in zip(NAMES,values,strict=True):
                    c=tables[tag][name][label]
                    right=(p==RUNNING if active else p==1)
                    excluded=not right and p!=UNCERTAIN
                    c.update(n=1, correct=int(right), excluded=int(excluded),
                             unknown=int(p==UNCERTAIN), room=int(before), strict=int(before and right),
                             strict_app=int(early and right), app_room=int(early),
                             still_waiting=int(t<aa), ended=int(t>=ab),
                             starts_late=int(t>=ba))
                    if group=='new' and d==5:
                        v=perchat[name][label][chat]
                        v.update(n=1,strict=int(before and right),excluded=int(excluded))
    sessions={}
    for name,panel in perchat.items():
        sessions[name]={}
        for label,bins in panel.items():
            vs=list(bins.values())
            sessions[name][label]=dict(chats=len(vs),largest=max(v['n'] for v in vs),
                passes=sum(v['strict']*5>=v['n']*4 and v['excluded']*20<=v['n'] for v in vs),
                macro={k:round(sum(v[k]/v['n'] for v in vs)/len(vs),5)
                       for k in ('strict','excluded')})
    return dict(published=replicate(data),chats={k:len(v) for k,v in sets.items()},
                coverage=stats,lag95_ms=lag,mixed=len(mixed(data)),windows=windows(data,solo),
                sessions=sessions,groups=tables)


if __name__=='__main__':
    result=evaluate(rows(0),rows(1))
    print(result['published'])
    print(dict(result['coverage']))
    for k,v in result['groups']['new/5'].items():
        print(k,dict(v))
    record('results412.json',result)
