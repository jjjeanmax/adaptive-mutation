"""Paired transition and window evaluation with the original 80/5 denominators."""
from collections import Counter
from measure88 import (HERE,MODELS,KIND,Path,sys,check,runs,DENSE)
from cadence85 import (read,timeline,windows,PROFILES,sha,write,changes,
                       bisect_right,bisect_left,LIMIT,ns)
from phase_replay.cadence import MODELS as PRIOR,KIND as OLD


def read_trace(data,name):
    is_old = name=='background'
    path = HERE/('background85.json' if is_old else name+'88_trace.json')
    result = read(path)
    check(result['model']==name and result['selection']==(PRIOR if is_old else MODELS)[name]
          and result['kind']==(OLD if is_old else KIND),'trace configuration')
    groups = {p:[] for p in PROFILES}
    for r,(rid,obs) in zip(data,result['runs'],strict=True):
        check(r['run_id']==rid,'incorrect mapping')
        row = timeline(r,DENSE,obs)
        row['events'] = sorted(ns(e['received_s']) for e in r['events'])
        groups[r['profile']].append(row)
    check(all(len(rows)==72 for rows in groups.values()),'population')
    return groups,sha(path)


def key_stats(items,stride):
    s = windows(items,stride)
    c = s['confusion']
    s.update(false_routine=sum(x[0] for x in c[1:]),false_active=sum(c[0][1:6]),
             correct=sum(x[j] for j,x in enumerate(c)))
    return s


def endpoints(rows,delay=0):
    out = []
    for r in rows:
        at = [t+delay*1000000 for t in r['arrivals']]
        for info,(_,old,_),(t,q,b) in zip(changes(r,delay),r['segments'][:-1],r['segments'][1:],strict=True):
            i = min(bisect_left(at,b),bisect_right(at,t+LIMIT))-1
            call = r['calls'][i] if i>=0 and r['cuts'][i]>t else 7
            check(info['latest']==(call==q),'inconsistent deadline')
            seen = call!=7 and bisect_left(r['events'],r['cuts'][i])>bisect_left(r['events'],t)
            out.append((old,q,call,seen,info['held'],info['hit'],info['paired_latest']))
    return out


def describe(rows):
    return dict(n=len(rows),latest=sum(q==c for o,q,c,*_ in rows),
                first=sum(x[5] for x in rows),held=sum(x[4] for x in rows),
                paired_latest=sum(x[6] for x in rows),
                correct_after_new_event=sum(q==c and seen for o,q,c,seen,*_ in rows),
                wrong=sum(c<6 and c!=q for o,q,c,*_ in rows),
                false_routine=sum(c==0 and q!=0 for o,q,c,*_ in rows),
                unknown=sum(c==6 for o,q,c,*_ in rows),unavailable=sum(c==7 for o,q,c,*_ in rows))


def transitions(rows,delay=0):
    items = endpoints(rows,delay)
    groups = dict(all=items,back=[x for x in items if x[1]==0],away=[x for x in items if x[0]==0],
                  active=[x for x in items if 0 not in x[:2]])
    return {k:describe(g) for k,g in groups.items()}


def evaluate(data):
    all_rows = {}
    out = {}
    for name in ('background',*MODELS):
        groups,checksum = read_trace(data,name)
        rows = [r for p in PROFILES for r in groups[p]]
        all_rows[name] = rows
        stress = read(HERE/(name+'88_stress.json'))
        by_profile = {}
        for profile,part in groups.items():
            anchors = key_stats(part,4)
            check(anchors['confusion']==stress[profile]['intact']['confusion'],'anchor calls')
            by_profile[profile] = dict(anchors=anchors,dense=key_stats(part,1),changes=transitions(part))
        item = dict(trace=checksum,profiles=by_profile,anchors=key_stats(rows,4),
                    dense=key_stats(rows,1),changes=transitions(rows),
                    extra50=transitions(rows,50),extra100=transitions(rows,100))
        check(item['changes']['all']['n']==2594 and item['changes']['back']['n']==678,'unmatched')
        for k in ('anchors','dense'):
            item[k]['class_conditions'] = sum(len(p[k]['pass_both']) for p in by_profile.values())
        out[name] = item
    for name,rows in all_rows.items():
        if name=='relative':
            continue
        a,b = endpoints(rows),endpoints(all_rows['relative'])
        pairs = {}
        for label in ('back','away','active','all'):
            changes_by_call = Counter()
            for left,right in zip(a,b,strict=True):
                o,q,u = left[:3]
                check((o,q)==right[:2],'reference mismatch')
                if label=='all' or label==('back' if q==0 else 'away' if o==0 else 'active'):
                    changes_by_call[('neither','gained','lost','both')[2*(u==q)+(right[2]==q)]] += 1
            pairs[label] = dict(changes_by_call)
        out[name]['relative_vs_this'] = pairs
    return out


if __name__=='__main__':
    data = evaluate(runs(Path(sys.argv[1]),'r06'))
    dest = HERE/'recovery88.json'
    if sys.argv[2:]==['--write']:
        write(dest,data)
    else:
        check(read(dest)==data,'mismatched recalculation')
    for name,r in data.items():
        a = r['anchors']
        print(name,r['changes']['back']['latest'],r['changes']['all']['latest'],sum(a['timely']),
              a['class_conditions'],a['false_routine'],a['false_active'],a['excluded'],a['ambiguous'])
