"""Аудит поступления 246Б2 и проверка причины 63 в первом опыте."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
import sys
import zlib

import live246b2 as q
from live246b2 import check, x
import score246b as s
from phase_request_path_model import feature
from phase_request_two_lines import winner, apply, METHOD

OUT=x.HERE/'score246b2.json'


def explain(history,cur):
    method,kind=q.CODES[cur]
    pos=0
    trace=[]
    while True:
        row=MODEL['phase'][pos]
        if row[0]<0:
            vote=winner(row[1:])
            pair=[apply(vote,MODEL['threshold']),apply(vote,81)]
            # Как в phase_request_dispatch_tree.walk, это правило проверяют
            # до обращения к дереву. Неиспользованный путь оставлен для аудита.
            skipped = kind==0 and not any(k%7 for _,_,k in history[-4:])
            return dict(leaf=pos,trace=trace,weights=row[1:],vote=list(vote),
                        raw_pair=pair,skipped=skipped,pair=[63,63] if skipped else pair)
        i,cut,left,right=row
        value=feature(i,history,METHOD[method],0,kind)
        trace.append([pos,i,value,cut])
        pos=left if 2*value<=cut else right


MODEL=json.loads((x.HERE/'model222.json').read_bytes())


def base_audit():
    check(s.result()==json.loads(s.OUT.read_bytes()))
    data=json.loads(zlib.decompress(b64decode(x.DEST.read_bytes())))
    path=explain(((0,1,0),),0)
    counts=Counter()
    gaps=[]
    for row in data['rows']:
        for j in row['blocks']['observed']['jobs']:
            a,b,k,t=j['proposed']
            check(k==0 and t==j['start']+x.GAP)
            if j['warm'] is None:
                counts['cold']+=1
                check((a,b)==x.UNKNOWN)
            else:
                gaps.append(j['cut']-j['warm'])
                check(0<gaps[-1]<x.GAP and [a,b]==path['pair'])
                counts['with_history']+=1
    return dict(counts=counts,gap_ns=s.table(gaps),explanation=path)


def validate(t,kind,old,cur,observed):
    check(t['kind']==kind and t['length']==len(x.REF) and t['correct'] is True)
    s.ordered(t,'setup prepared start work sampled cut available posted')
    s.ordered(t,'prepared previous_begin previous_done dequeue begin ready choice checked use done released')
    check(t['available']<=t['dequeue'] and t['cut']<t['done']<t['released'])
    check(t['live']==(kind in ('active','first')))
    if kind=='first':
        check(t['warm'] is None)
    else:
        check(t['warm_cut'] < t['warm'] <= t['prepared'] < t['start'])
        check(0 < t['cut']-t['warm'] < x.GAP)
    if not observed:
        check(t['received'] is None and tuple(t['used'])==x.UNKNOWN)
        return
    check(t['frame'] and not t['other'])
    check(t['emit']<=t['released'] and t['copied']>=t['posted'])
    s.ordered(t,'available observe emit')
    a,b,k,until=t['proposed']
    check(k==0 and until==t['start']+x.GAP)
    if kind=='first':
        check(t['lane'] is None and not t['args'] and not t['past'])
        check(t['previous']==-1 and (a,b)==x.UNKNOWN)
    else:
        method,code=q.CODES[old]
        past=[[METHOD[method],1,code]]
        check(t['previous']==t['warm_cut'] and t['past']==past and t['lane']==0)
        check(0<t['cut']-t['previous']<x.GAP)
        verb,cur_code=q.CODES[cur]
        answer=explain(tuple(map(tuple,past)),cur)['pair']
        check(t['args']==[[past,verb,0,cur_code,answer]])
        check(a&answer[0]==answer[0] and b==answer[1])
    expected=x.UNKNOWN
    if t['received'] is not None:
        s.ordered(t,'received effective checked',max(t['choice'],t['emit']))
        if t['live'] and t['effective']<until:
            expected=(a,b)
    check(tuple(t['taken'])==expected)
    if t['use']>=until:
        expected=x.UNKNOWN
    check(tuple(t['used'])==expected)


def overlaps(t):
    return t['previous_begin'] < t['available'] < t['previous_done']


def score(data,probe=False):
    check(data['pins']==q.pins()==json.loads(q.LOCK.read_bytes()))
    counts=defaultdict(Counter)
    intervals=defaultdict(lambda:defaultdict(list))
    masks=Counter()
    for entry,record in zip(q.schedule(probe),data['pairs'],strict=True):
        rev,kind,old,cur=entry
        check(entry==tuple(record[k] for k in ('rev','kind','old','cur')))
        ctrl,t=record['runs']['control'],record['runs']['observed']
        check(t['released']<=ctrl['setup'] if rev else ctrl['released']<=t['setup'])
        validate(t,kind,old,cur,True)
        validate(ctrl,kind,old,cur,False)
        m,times=s.point(t,ctrl,[],[])
        m['busy']=overlaps(t)
        m['busy_control']=overlaps(ctrl)
        m['both_busy']=m['busy'] and m['busy_control']
        m['pending']=t['available'] < t['previous_done']
        m['waiting_control']=ctrl['available'] < ctrl['previous_done']
        m['start_inside']=t['previous_begin'] < t['start'] < t['previous_done']
        m['during']=max(t['observe'],t['previous_begin'])<min(t['emit'],t['previous_done'])
        m['single_received']=m['got'] and m['single']
        m['data_before_close']=t['cut']<t['done']<t['released']
        m['model_called']=bool(t['args'])
        if t['warm'] is not None:
            times['gap']=t['cut']-t['previous']
        groups=['all',kind,kind+str(rev)]
        if kind=='active':
            masks[str(t['proposed'][0])]+=1
            if m['busy']:
                groups.append('active_busy')
            if m['both_busy']:
                groups.append('active_both')
            if m['single']:
                groups.append('active_single')
            if old==0 and cur==0:
                groups.append('initial_method')
        for key in groups:
            counts[key].update({k:int(v) for k,v in m.items()})
            if key in ('all','active','active_both'):
                for name,v in times.items():
                    intervals[key][name].append(v)
    return dict(n=len(data['pairs']),counts=counts,masks=masks,
                durations_ns={k:{name:s.table(v) for name,v in g.items()} for k,g in intervals.items()},
                original=base_audit())


def result():
    data=json.loads(zlib.decompress(b64decode(q.DEST.read_bytes().strip(),validate=True)))
    return dict(score(data),archive=x.digest(q.DEST),lock=x.digest(q.LOCK),
                native=data['native'],python=data['python'],zlib=data['compression'])


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    data=result()
    if sys.argv[1:]:
        with OUT.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(data,f,indent=2,sort_keys=True)
            f.write('\n')
    else:
        check(data==json.loads(OUT.read_bytes()))
    print('Проверено пар',data['n'],'SHA-256',x.digest(OUT))
