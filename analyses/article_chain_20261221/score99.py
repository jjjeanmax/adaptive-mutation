"""Count every experimental schedule against both clocks using identical saved timings."""
from bisect import bisect_left, bisect_right
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from score98 import MODES, START, STEP, DUE, HORIZON, PROFILES, read, require, reference, verdict, schedule
from refresh99 import replay, MASK
from audit99 import validate, FIELDS
from measure98 import data, sha, streams, PIN
from older98 import clocks, END, earlier
from matched96 import visible, compare, RULES as SLOTS

PAIRED = ('control','check4','extra','return0','extend','primary')
DETAIL = ('offset0 offset1 offset2 early5 early5_hit early5_wrong early5_unknown '
          'use_early5 use_early5_wrong gained lost removed_wrong new_wrong fixed '
          'masked correct_to_wrong use_4_as_5 use_5_as_4 use_changed').split()


def blank():
    return [Counter(dict.fromkeys((*FIELDS,*DETAIL),0)) for _ in range(6)]


def passed(c,prefix):
    n = c[prefix+'n']
    return n>0 and 5*c[prefix+'hit']>=4*n and 20*c[prefix+'wrong']<=n


def finish(cells):
    totals = Counter(dict.fromkeys((*FIELDS,*DETAIL,'passed','pass_use','pass_both'),0))
    for c in cells:
        for p in ('','use_'):
            require(c[p+'n']==sum(c[p+k] for k in ('hit','wrong','unknown','late')),'balance')
        require(c['n']==sum(c['offset'+str(i)] for i in range(3)),'offsets')
        c['passed'],c['pass_use'] = passed(c,''),passed(c,'use_')
        c['pass_both'] = c['passed'] and c['pass_use']
        totals.update(c)
    return totals


def score(cells,ts,qs,t,end,call,routine,offset,horizon,baseline=None):
    k = bisect_left(ts,t)-1
    j = bisect_right(ts,end)-1
    q = qs[k]
    next_change = min(horizon,ts[k+1]) if k+1<len(ts) else horizon
    first = k>0 and t-ts[k]<=START
    valid = end<next_change and end<=t+DUE
    label = verdict(q,end,t,next_change,call)
    c = cells[q]
    c.update(n=1,deadline=end>t+DUE,first=first,first_hit=first and label=='hit',
             first_wrong=first and label=='wrong',wholly_routine=routine,
             routine_alert=routine and call not in (0,6),false_routine=q!=0 and call==0,
             false_active=q==0 and call not in (0,6))
    c[label] += 1
    c['offset'+str(offset)] += 1
    if first and q==5 and qs[k-1]==4:
        c['early5'] += 1
        if label!='late':
            c['early5_'+label] += 1
    if baseline:
        c.update(gained=baseline!='hit' and label=='hit',lost=baseline=='hit' and label!='hit',
                 new_wrong=baseline!='wrong' and label=='wrong',removed_wrong=baseline=='wrong' and label!='wrong',
                 fixed=baseline=='wrong' and label=='hit',masked=baseline=='wrong' and label=='unknown',
                 correct_to_wrong=baseline=='hit' and label=='wrong')
    if end<horizon:
        actual = qs[j]
        early = j>0 and end-ts[j]<START
        wrong = call not in (actual,6)
        u = cells[actual]
        u.update(use_n=1,use_hit=call==actual and end<=t+DUE,use_wrong=wrong,use_unknown=call==6,
                 use_late=call==actual and end>t+DUE,use_first=early,use_first_wrong=early and wrong,
                 use_as_0=call==0 and actual!=0,use_as_4=call==4 and actual!=4,
                 use_false_routine=call==0 and actual!=0,use_false_active=actual==0 and call not in (0,6),
                 use_4_as_5=call==5 and actual==4,use_5_as_4=call==4 and actual==5,use_changed=j!=k)
        if early and actual==5 and qs[j-1]==4:
            u['use_early5'] += 1
            u['use_early5_wrong'] += wrong
    return q,valid,label


def matches(groups):
    out = {}
    for a,b in [(0,3),(0,5),(3,5),(4,5)]:
        row = compare(groups,a,b,benign=a==0)
        old = row.pop('outcomes')
        row['outcomes'] = {name:old[k] for name,k in zip(PAIRED,SLOTS,strict=True)}
        out[f'q{a}_q{b}'] = row
    return out


def evaluate(records,mode,part):
    old = part=='r04'
    stem = 'earlier98' if old else mode+'98'
    trace = read(stem+'_trace')
    prev = read(stem+'_result')
    require(sha(HERE/(stem+'_trace.json'))==prev['trace'] and trace['selection']==PIN,'trace')
    horizon = END if old else HORIZON
    profiles = PROFILES if part=='r06' else ('test',)
    cells = {p:{m:blank() for m in MASK} for p in profiles}
    runs = trace['runs'] if old else trace['runs'][:36] if part=='r05' else trace['runs'][36:]
    pairs = defaultdict(lambda:defaultdict(list))
    digest = sha256()
    flagged = Counter(dict.fromkeys(MASK,0))
    if part=='r06':
        batch = ((row,events) for i,(row,_,events) in enumerate(streams(records,mode)) if i>=36)
    else:
        batch = ((r,None) for r in (records if old else records[:36]))
    for (r,events),(uid,log) in zip(batch,runs,strict=True):
        require(uid==r['run_id'],'order')
        p = r['profile'] if part=='r06' else 'test'
        track = {m:replay(log,m) for m in MASK}
        clock = clocks(log) if old else schedule(log)
        ts,qs = reference(r)
        routine = r['scenario']==0
        refs = visible(events,r['events'],ts) if events is not None else None
        alerts = set()
        for i in range(0,len(log),4):
            t = START+STEP*i
            base = None
            valid,answers = {},{}
            for m,seq in track.items():
                j,call = seq[i//4]
                if m=='primary':
                    digest.update(bytes((j-i,call)))
                q,valid[m],mark = score(cells[p][m],ts,qs,t,clock[j],call,routine,j-i,horizon,base)
                if m=='control':
                    base = mark
                answers[m] = call
                if routine and call not in (0,6):
                    alerts.add(m)
            if refs is not None and refs[i//4] is not None:
                pairs[p,refs[i//4]][q].append((uid,i//4,routine,[valid[m] for m in PAIRED],
                                               [answers[m] for m in PAIRED]))
        flagged.update(alerts)
    totals = {m:Counter() for m in MASK}
    for p,methods in cells.items():
        for m,rows in methods.items():
            totals[m].update(finish(rows))
    out = dict(trace=prev['trace'],profiles=cells,totals=totals,alert_runs=flagged,
               choices_sha256=digest.hexdigest())
    if part=='r06':
        audit = read('audit99_result')[mode]
        require(audit['choices_sha256']==out['choices_sha256'] and
                flagged['primary']==audit['alert_runs'],'reconstructed selector')
        for p in profiles:
            validate(cells[p]['control'],prev['profiles'][p]['selective_constant'])
            validate(cells[p]['primary'],audit['profiles'][p])
        out['matched'] = matches(pairs)
    elif part=='r05':
        validate(cells['test']['control'],prev['r05_by_phase']['selective_constant'])
    else:
        for c,ref in zip(cells['test']['control'],prev['cells']['selective_constant'],strict=True):
            require(all(c[k]==v for k,v in ref.items() if k in c),'r04 control')
    for m,c in totals.items():
        base = totals['control']
        require(c['hit']==base['hit']+c['gained']-c['lost'] and
                c['wrong']==base['wrong']+c['new_wrong']-c['removed_wrong'],'paired totals')
    return out


def write(stem,output,flags):
    require(flags in ([],['--write']),'flags')
    if flags:
        with (HERE/(stem+'.json')).open('x',encoding='utf8',newline='\n') as f:
            json.dump(output,f,sort_keys=True,indent=1,allow_nan=False)
            f.write('\n')
    else:
        require(output==read(stem),'reproduction')


if __name__=='__main__':
    folder,*flags = sys.argv[1:]
    root = Path(folder)
    records = data(root)
    older = earlier.read(root)
    earlier.verify(older,root)
    results = {'r04':evaluate(older,'clean','r04')}
    for part in ('r05','r06'):
        results[part] = {m:evaluate(records,m,part) for m in MODES}
        results[part+'_totals'] = {m:dict(sum((v['totals'][m] for v in results[part].values()),Counter()))
                                   for m in MASK}
    write('score99_result',results,flags)
    for m,c in results['r06_totals'].items():
        print(m,*[c.get(k,0) for k in ('pass_both','hit','wrong','use_wrong','early5_hit','early5_wrong')])
