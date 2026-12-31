"""Post-hoc subgroup check. Never expose the retrospective category to the estimator."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from forecast412 import (HERE, Counter, json, pairwise, DAY, rows, pairs, ms, record, check,
                         predictions)
from forecast412b import program
from score412b import at_use
from score412c import sample, label
from score412d import classify, Band
from collections import defaultdict


def audit(data):
    prev={v['chat'] for v in data if v['day']<DAY}
    sub=defaultdict(Counter)
    lines=defaultdict(Counter)
    source=defaultdict(Counter)
    silent=defaultdict(Counter)
    chats=defaultdict(set)
    band=Band(*json.loads((HERE/'results412d.json').read_bytes())['band'])
    for i,a,b in pairs(data):
        if b['day']<DAY or b['chat'] in prev:
            continue
        r=all(v['does']=='only reads' for v in (a,b))
        aa,ab,ba,bb=[ms(v,k) for v in (a,b) for k in ('process_started','process_ended')]
        eligible=r and all(v['judged_by']=='Claude Code' for v in (a,b))
        kind='native' if eligible else 'script' if r else 'other'
        source[kind]['all']+=1
        if None in (aa,ab,ba,bb):
            continue
        source[kind]['timed']+=1
        y,_=sample(a,b)
        w=ms(b,'written')
        y2='live' if aa<=ba<ab else 'done' if ab<=ba else 'waiting'
        decisions=program(a,b,90)
        single=predictions(i,a,b,90,5)[1]
        forecast=classify(i,a,b,band,None,False)
        tags=['all',kind]
        if r:
            tags.append('both')
            if not (a['answered_s'] and ms(a,'answered')<w+5):
                tags.append('open')
        for tag in tags:
            chats[tag].add(a['chat'])
            sub[tag][label(y)+'/'+label(forecast)]+=1
            if all(not v[k+'_s'] or ms(v,k)>=w+250
                   for v,k in ((a,'started'),(b,'started'),(a,'answered'))):
                check(ba>=w+250)
                silent[tag][y2]+=1
            lines[tag+'/original'][y2+'/'+str(single)]+=1
            for mode in ('strict','use','fresh'):
                for name in ('early','dispatch','forced'):
                    val=at_use(decisions[name],ba,w,mode)
                    lines[tag+'/'+mode+'/'+name][y2+'/'+str(val)]+=1
    return dict(sub=sub,decisions=lines,sources=source,
                silent=silent,chats={k:len(v) for k,v in chats.items()})


if __name__=='__main__':
    s=audit(rows(0))
    record('results412e.json',s)
    print(dict(s['sources']),s['chats'],dict(s['silent']))
    for k in ('both','open'):
        print(k,s['sub'][k])
        for kind in ('original','strict/dispatch','use/dispatch','strict/forced'):
            print(kind,s['decisions'][k+'/'+kind])
