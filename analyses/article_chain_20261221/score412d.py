"""Additional descriptive test on the already opened optionOS rows."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from score412c import (HERE, Counter, json, DAY, rows, pairs, ms, record, check,
                       Task, Receipt, Band, fit, decide, STATES, WAIT, LIVE, DONE,
                       UNKNOWN, defaultdict, sample, label)


def triples(rows):
    return [[sum(v for k,v in rows.items() if k.startswith(label(y)+'/')),
             rows[label(y)+'/'+label(y)],rows[label(y)+'/unknown']] for y in STATES]


def classify(i,a,b,rule,hidden,detected):
    t=ms(b,'written')+5
    task=Task('calls',a['chat'],a['claude_code'],a['reply'],'local',a['place'])
    def ob(k):
        v=ms(a,k)
        if k!=hidden and v is not None and v<t:
            return Receipt(task,v,v)
    return decide(rule,task,t,ob('started'),ob('answered'),verified_scope=True,
                  complete_start=not(detected and hidden=='started'),
                  complete_answers=not(detected and hidden=='answered')).states


def bounds(rows):
    # Positive labels chosen optimistically using all reference labels after scoring.
    # Only the silent subgroup is constrained. All other items assumed correct.
    dp={0:0}
    for _,(live,idle) in sorted(rows.items()):
        for loss,hits in list(dp.items()):
            if loss+idle<=2716//20:
                dp[loss+idle]=max(dp.get(loss+idle,0),hits+live)
    active=sum(v[0] for v in rows.values())
    return dict(groups=len(rows),live=active,inactive=sum(v[1] for v in rows.values()),
                upper=23-active+max(dp.values()))


def evaluate(data):
    older={v['chat'] for v in data if v['day']<DAY}
    timed=[(i,a,b) for i,a,b in pairs(data) if a['process_started_s'] and b['process_started_s']]
    band=fit([sample(a,b) for i,a,b in timed if b['day']<DAY],abstain_after_notice=True)
    check(band and not band.low)
    totals=defaultdict(Counter)
    stress=defaultdict(lambda:[Counter() for _ in range(32)])
    windows=defaultdict(lambda:defaultdict(lambda:[0,0]))
    silent=defaultdict(Counter)
    chats=defaultdict(set)
    for i,a,b in timed:
        y,_=sample(a,b)
        group='train' if b['day']<DAY else 'seen' if b['chat'] in older else 'new'
        base=classify(i,a,b,band,None,False)
        tags=[group]
        if group=='new':
            tags.append('worker' if b['worker'] else 'other')
        for tag in tags:
            totals[tag][label(y)+'/'+label(base)]+=1
        if group!='new':
            continue
        for field in ('started','answered'):
            for detected in (True,False):
                loss=classify(i,a,b,band,field,detected)
                batch=stress[field+('/detected' if detected else '/hidden')]
                for offset in range(32):
                    p=loss if (i+offset)%32<4 else base
                    batch[offset][label(y)+'/'+label(p)]+=1
        aa,ab,ba=(ms(a,'process_started'),ms(a,'process_ended'),ms(b,'process_started'))
        truth=WAIT if ba<aa else LIVE if ba<ab else DONE
        chats[label(truth)].add(a['chat'])
        final=ms(b,'written')+250
        def visible(r,k):
            return bool(r[k+'_s']) and ms(r,k)<final
        if any(visible(r,k) for r,k in ((a,'started'),(b,'started'),(a,'answered'))):
            continue
        check(ba>=final)
        earlier=data[i+1-int(a['place']):i]
        check(all(p['reply']==a['reply'] for p in earlier))
        before=tuple((int(visible(p,'started')),int(visible(p,'answered'))) for p in earlier)
        kinds=[('no_event',()) ,('history_bits',before)]
        if not (visible(a,'hook') or visible(b,'hook')):
            kinds.extend([('no_hook',()),('no_hook_bits',before)])
        for k,key in kinds:
            silent[k][label(truth)]+=1
            windows[k][key][int(truth!=LIVE)]+=1
    return dict(band=list(band),counts=totals,truth_order=list(map(label,STATES)),
                chats={k:len(v) for k,v in chats.items()},silent=silent,
                bounds={k:bounds(v) for k,v in windows.items()},
                shifts={k:[triples(v) for v in many] for k,many in stress.items()})


if __name__=='__main__':
    s=evaluate(rows(0))
    record('results412d.json',s)
    print(s['band'],s['chats'],dict(s['bounds']))
    print(dict(s['silent']))
    for k,v in s['counts'].items():
        print(k,v)
    for k,v in s['shifts'].items():
        passed=sum(all(h*5>=n*4 and (n-h-u)*20<=n for n,h,u in item) for item in v)
        print(k,passed,[[min(x),max(x)] for x in zip(*[[t for n,h,u in item
                                              for t in (h,n-h-u)] for item in v])])
