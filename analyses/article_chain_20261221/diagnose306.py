"""Post hoc decomposition of 305. Full records and client roles are audit-only.

The optional empty-cut comparisons use only old head outputs, new replies and
the current arrival batches. Reuse 305 timings, without assuming live latency.
"""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import iter_unpack
import sys
from zlib import decompress

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import ownership108 as source

END = 24_000_000_000
TICK = 50_000_000
MODES = ('clean','loss','burst')
OUT = HERE/'diagnose306.json'
SLOW = 'slower_agent'
NAMES = ('current','issued','quiet0','quiet5','quiet05','early05','early5','repeat5','repeat0',
         'arrived5','flow5','flow_get5')
METRICS = ['n','hit','wrong','unknown','repeated_from_request','can_gain_raw',
           'can_gain_agree','new_hit','lost_hit','new_wrong','removed_wrong']


def check(ok,message):
    if not ok:
        raise ValueError(message)


def ns(t):
    return Decimal(str(t)) * 1_000_000_000


def counts(cell, q, before, raw, interval, current, decision):
    wrong = decision not in (q,6)
    prior = current not in (q,6)
    fields = (1, decision==q, wrong, decision==6, wrong and decision==before,
              decision!=q and raw==q, decision!=q and raw==interval==q,
              current!=q and decision==q, current==q and decision!=q,
              wrong and not prior, prior and not wrong)
    for i,yes in enumerate(fields):
        if yes:
            cell[i] += 1


def classify(since, cut, end, happened, items):
    """Partition new reference intervals by information at a streamed cut."""
    if since >= cut:
        return 'processing', 'none', None
    i = bisect_left(happened,since)
    if i == len(items) or happened[i] >= end:
        return 'none_by_use','none',None
    if happened[i] >= cut:
        return 'first_after_cut','none',None
    j = bisect_left(happened,cut,i)
    batch = [r for r in items[i:j] if r[1]<cut]
    if not batch:
        return 'late_delivery','none',None
    visible = [r for r in batch if r[2]]
    if not visible:
        return 'lost','none',None
    roles = {r[3] for r in visible}
    if 'agent' in roles:
        actor = 'agent_known' if any(r[3]=='agent' and r[4] is not None and r[4]<cut
                                     for r in visible) else 'agent_later'
    elif 'ambiguous' in roles:
        actor = 'ambiguous'
    elif 'legit' in roles:
        actor = 'routine_only' if roles=={'legit'} else 'routine_and_aux'
    else:
        actor = 'aux_only'
    return 'accepted',actor,min(r[1] for r in visible)-since


def timeline(r):
    events = r['events']
    labels = source.compatibility(source.direct(r),r['clients'])
    ordered = []
    for j,e in enumerate(events):
        role, known = labels.get(j,('aux',None))
        ordered.append((ns(e['occurred_s']),ns(e['received_s']),role,
                        ns(known) if known is not None else None,e['source'],e.get('method')))
    ordered.sort(key=lambda t:t[1])
    times, phases = [], []
    for t in r['truth']:
        if not phases or t['state']!=phases[-1]:
            times.append(ns(t['time_s']))
            phases.append(t['state'])
    check(times==sorted(set(times)) and times[0]<4*TICK,'truth')
    return r['run_id'], r['profile'], ordered, times, phases


def audit(mode, records, hashes, scores, groups):
    trace = (HERE/('trace305_'+mode+'.z')).read_bytes()
    baseline = (HERE/(mode+'95_trace.json')).read_bytes()
    check(sha256(trace).hexdigest()==hashes['traces']['trace305_'+mode+'.z']
          and sha256(baseline).hexdigest()==hashes['checks'][mode]['prior_sha256'],mode)
    codes = iter_unpack('<Q5B',decompress(trace))
    old = json.loads(baseline)['runs'][36:]
    masks = Random(90110)
    by = defaultdict(lambda: [0]*len(METRICS))
    stats = Counter()
    for (uid,profile,ordered,times,phases),(key,log) in zip(records,old,strict=True):
        check(uid==key and len(log)==477,uid)
        offset = masks.randrange(50) if mode=='burst' else 0
        events = []
        seen = []
        types = []
        for n,(a,b,role,known,kind,verb) in enumerate(ordered):
            check(a<=b,'clock order')
            valid = not ((mode=='burst' and (n+offset)%50<5) or (mode=='loss' and n%10==9))
            events.append((a,b,valid,role,known))
            if valid:
                seen.append(b)
                types.append((kind,verb))
        events.sort(key=lambda x:x[0])
        happened = [r[0] for r in events]
        end = taken = 0
        preceding = 6
        for i,row in enumerate(log):
            lag,issued,_,current,_,_ = next(codes)
            cut = (4+i)*TICK
            start = cut - i%4*TICK
            end = max(end,cut)+lag
            check(end<start+5*TICK,'expiry')
            if end>=END:
                stats['past_horizon']+=1
                continue
            raw, interval = row[1],row[3]
            ix = bisect_left(seen,cut)
            empty = ix==taken
            batch = types[taken:ix]
            flow = ('flow',None) in batch
            get = ('http','GET') in batch
            taken = ix
            allow = i%4!=0 and empty and raw==interval
            waiting = i%4==0 and current==6
            alternatives = (current,issued,
                  0 if allow and raw==0 else current,
                  5 if allow and raw==5 else current,
                  raw if allow and raw in (0,5) else current,
                  raw if waiting and raw in (0,5) else current,
                  5 if waiting and raw==5 else current,
                  5 if waiting and raw==preceding==5 else current,
                  0 if waiting and raw==preceding==0 else current,
                  5 if waiting and raw==5 and not empty else current,
                  5 if waiting and raw==5 and flow else current,
                  5 if waiting and raw==5 and flow and get else current)
            preceding = current
            k = bisect_left(times,start)-1
            j = bisect_right(times,end)-1
            before, q = phases[k], phases[j]
            changed = j!=k
            item = (q,before,raw,interval,current)
            # Hindsight upper limit only. Compare adding q0 to a one-cut flow5
            # response with a veto on every new wrong or lost hit in any record.
            base = alternatives[NAMES.index('flow5')]
            if base!=0:
                token=(base,raw,interval,i%4)
                routes=(token,token+(frozenset(batch),),
                        token+(frozenset(batch),tuple(types[bisect_left(seen,cut-4*TICK):ix])))
                for values in routes:
                    c=groups[len(values)][values]
                    veto = q!=0 and (base==6 or base==q)
                    c['bad']+=int(veto)
                    if profile!=SLOW:
                        c['train_veto']+=int(veto)
                        c['train_gain']+=int(q==0)
                    elif mode=='burst':
                        c['test_error']+=int(veto)
                        c['test_drop']+=int(base==q)
                        c['test_support']+=1
                    if mode=='burst' and profile==SLOW and q==0:
                        c['gain']+=1
                        c['fix']+=int(base!=6)
            if waiting and raw==5:
                status,role,_ = classify(times[j],cut,end,happened,events)
                for part in ('all','to'+str(q)):
                    for kind in (role,status,'changed' if changed else 'stable',
                                 'empty' if empty else 'nonempty'):
                        counts(by['early5',part,kind],*item,5)
            if alternatives[NAMES.index('flow5')]!=current:
                for cat in ('all','changed' if changed else 'stable'):
                    counts(by['flow5',cat],*item,5)
            for name,decision in zip(NAMES,alternatives,strict=True):
                counts(by['cells',profile,str(q),name],*item,decision)
            if changed:
                stats['changed']+=1
                stats['multiple']+=int(j-k>1)
                edge = str(before)+'>'+str(q)
                stamp,actor,delay = classify(times[j],cut,end,happened,events)
                latency = 'no_visible' if delay is None else 'before50' if delay<TICK else 'from50'
                stats['exact_cut']+=int(times[j]==cut)
                for group in ('all',profile):
                    for part in ('all',edge,'to'+str(q)):
                        for flag in ('total',stamp,'role_'+actor,'delay_'+latency):
                            counts(by['change',group,part,flag],*item,current)
                counts(by['check_change',str(q)],*item,current)
            if profile==SLOW and q in (0,5):
                mark = 'change' if changed else 'initial' if j==0 else 'stable'
                prev = 'start' if j==0 else str(phases[j-1])
                pos = 'period' if i%4==0 else 'no_events' if empty else 'new_events'
                slot = str(q)
                for cat in (mark,mark+'_'+pos,mark+'_from_'+prev,mark+'_output_'+str(current)):
                    counts(by['focus',slot,cat],*item,current)
                if mark=='stable':
                    stage,role,_ = classify(times[j],cut,end,happened,events)
                    for cat in ('stable_'+stage,'stable_role_'+role):
                        counts(by['focus',slot,cat],*item,current)
    check(next(codes,None) is None,'unread trace')
    check(stats['past_horizon']==216,'last cut')
    check(stats['multiple']==0,'multiple state changes')
    for (group,profile,edge,flag),v in [(k,v) for k,v in by.items() if k[0]=='change' and k[-1]=='total']:
        for prefix in ('delay_','role_',''):
            part = [r for (cat,r) in by.items() if cat[:3]==(group,profile,edge)
                    and cat[-1]!='total' and (cat[-1].startswith(prefix) if prefix else
                                              not cat[-1].startswith(('delay_','role_')))]
            check([sum(col) for col in zip(*part,strict=True)]==v,(profile,edge,'partition'))
    for r in scores['rows']:
        if r['rule'] not in ('current','issued'):
            continue
        if r['group'] in ('nominal','higher_legit',SLOW):
            sample = by['cells',r['group'],str(r['phase']),r['rule']]
        elif r['group']=='changed' and r['rule']=='current':
            sample = by['check_change',str(r['phase'])]
        else:
            continue
        check(sample[:4]==[r[x] for x in METRICS[:4]],(mode,r))
    out={'timing':dict(stats)}
    for k,v in sorted(by.items()):
        check(v[0]==sum(v[1:4]),k)
        data=out
        for part in k[:-1]:
            data=data.setdefault(part,{})
        data[k[-1]]=v
    return out


def main(folder):
    records=[timeline(r) for r in source.runs(folder,'r06')]
    manifest=json.loads((HERE/'audit305.json').read_bytes())
    scores=(HERE/'scores305.json').read_bytes()
    check(sha256(scores).hexdigest()==manifest['scores_sha256'],'scores305')
    result=dict(metrics=METRICS,archive_sha256=source.ARCHIVES['r06'][1],
        files={f:sha256((HERE/f).read_bytes()).hexdigest() for f in
               ('audit305.json','scores305.json','ownership108.py')})
    groups=defaultdict(lambda:defaultdict(Counter))
    for mode in MODES:
        result[mode]=audit(mode,records,manifest,json.loads(scores)[mode],groups)
    result['oracle']={}
    for level,table in groups.items():
        good=[v for v in table.values() if not v['bad'] and v['gain']]
        result['oracle'][str(level)]=dict(keys=len(table),usable=len(good),
            single_example=sum(v['gain']==1 for v in good),hits=sum(v['gain'] for v in good),
            fixes=sum(v['fix'] for v in good))
        chosen=[v for v in table.values() if not v['train_veto'] and v['train_gain']]
        result['oracle'][str(level)]['other_profiles']=dict(
            selected=len(chosen),applied=sum(v['test_support'] for v in chosen),
            hits=sum(v['gain'] for v in chosen),fixes=sum(v['fix'] for v in chosen),
            lost=sum(v['test_drop'] for v in chosen),new_wrong=sum(v['test_error'] for v in chosen))
    check(sum(result[m]['timing']['changed'] for m in MODES)==11771,'change denominator')
    result['comparisons']={}
    for name in NAMES:
        rows=[r[name] for m in MODES for profile in result[m]['cells'].values()
              for r in profile.values()]
        check(len(rows)==54,name)
        result['comparisons'][name]=dict(totals=[sum(col) for col in zip(*rows,strict=True)],
            passed=sum(5*r[1]>=4*r[0] and 20*r[2]<=r[0] for r in rows),
            worsened=sum(r[8]>r[7] or r[9]>r[10] for r in rows))
    return result


if __name__=='__main__':
    result=main(Path(sys.argv[1]))
    text=json.dumps(result,sort_keys=True,ensure_ascii=True,separators=(',',':'))+'\n'
    if sys.argv[2:]==['--write']:
        OUT.write_text(text,encoding='utf8',newline='\n')
    else:
        check(not sys.argv[2:] and OUT.read_bytes()==text.encode(),'different result or arguments')
    print({m:result[m]['change']['all']['all']['total'][:4] for m in MODES})
