"""Audit disaggregated waiting states, misbindings and expiry on the same calls."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from forecast412 import (HERE, Counter, json, pairwise, DAY, rows, pairs, ms, record, check,
                         Task, Receipt, predictions)
from forecast412b import program
from phase_stage412 import Band, fit, decide, STATES, WAIT, LIVE, DONE, UNKNOWN
from collections import defaultdict


def sample(a,b):
    t=ms(b,'written')+5
    start,end=ms(a,'started'),ms(a,'answered')
    aa,ab=ms(a,'process_started'),ms(a,'process_ended')
    y=WAIT if t<aa else LIVE if t<ab else DONE
    value=('answer' if end is not None and end<t else 'absent'
           if start is None or start>=t else t-start)
    return y,value


def replay(a,b,band,variant):
    at=ms(b,'written')+5
    task=Task('calls',a['chat'],a['claude_code'],a['reply'],'local',a['place'])
    def ob(k,d=0):
        v=ms(a,k)
        if v is not None and v+d<at:
            return Receipt(task,v,v+d)
    start=(ob('process_started',5) if variant=='meter' else None if variant in ('hidden','missing')
           else ob('started'))
    return decide(band,task,at,start,ob('answered'),verified_scope=True,
                  complete_answers=True,complete_start=variant!='missing').states


def label(y):
    return {WAIT:'waiting',LIVE:'running',DONE:'done',UNKNOWN:'unknown'}[y]


def audit(data):
    previous={v['chat'] for v in data if v['day']<DAY}
    timed=[(i,a,b) for i,a,b in pairs(data) if a['process_started_s'] and b['process_started_s']]
    train=[sample(a,b) for i,a,b in timed if b['day']<DAY]
    band=fit(train)
    check(band is not None)
    arms=dict(notice=Band(0,0),lag=Band(0,90),fit=band,meter=Band(0,0))
    counts=defaultdict(Counter)
    changes=Counter()
    evidence=Counter()
    shifts=defaultdict(lambda:[Counter() for _ in range(32)])
    late=Counter()
    y_age=defaultdict(Counter)
    for i,a,b in timed:
        group='train' if b['day']<DAY else 'seen' if b['chat'] in previous else 'new'
        y,value=sample(a,b)
        forecasts={arm:replay(a,b,rule,arm) for arm,rule in arms.items()}
        for arm,p in forecasts.items():
            counts[group+'/'+arm][label(y)+'/'+label(p)]+=1
        if group!='new':
            continue
        if type(value) is int:
            y_age[value][y]+=1
        w=ms(b,'written')
        aa,ab,ba,bb=[ms(v,k) for v in (a,b) for k in ('process_started','process_ended')]
        check(w+5<ba)
        s,e,u=ms(a,'started'),ms(a,'answered'),ms(b,'started')
        target=WAIT if ba<aa else LIVE if ba<ab else DONE
        early=predictions(i,a,b,90,5)[1]
        stream=program(a,b,90)
        changes['reference_diff']+=int(stream['early'][0][1]!=early)
        changes['reference_'+label(target)+'/'+str(early)]+=1
        changes['early_end']+=int(e is not None and e<ab)
        changes['early_ms']=max(changes['early_ms'],ab-e if e is not None else 0)
        if target==LIVE:
            for tag,v in [('A',s),('B',u)]:
                late[tag]+=int(v is None or max(w,v)+5>=min(ba,w+250))
            late['process']+=int(ba>=w+250)
        recent=[pair for pair in stream['dispatch'] if pair[0]<ba and ba-pair[0]<250]
        when,answer=recent[-1] if recent else (None,UNKNOWN)
        proof=s if answer==2 else e if answer==1 else None
        if proof is not None:
            check(proof<=when-5)
        fresh=answer if proof is not None and ba-proof<250 else 3
        evidence[label(target)+'/'+str(fresh)]+=1
        for variant in ('hidden','missing'):
            loss=replay(a,b,band,variant)
            for offset in range(32):
                pred=loss if (i+offset)%32<4 else forecasts['fit']
                shifts[variant][offset][label(y)+'/'+label(pred)]+=1
    # Threshold sensitivity for the U-only rule (L=0) using already seen labels.
    # Among the observed positive ages <= U an abstention replaces 'running'.
    live=counts['new/notice']['running/running']
    errors=counts['new/notice']['waiting/running']
    n=sum(v for k,v in counts['new/notice'].items() if k.startswith('waiting/'))
    curve=[]
    for upper,hist in sorted(y_age.items()):
        errors-=hist[WAIT]
        live-=hist[LIVE]
        if errors*20<=n:
            curve.append(dict(upper=upper,hits=live,waiting_errors=errors))
            break
    return dict(band=list(band),counts=counts,shifts=shifts,changes=changes,
                latest=evidence,late=late,oracle=curve)


if __name__=='__main__':
    data=rows(0)
    res=audit(data)
    for k in ('band','changes','latest','late','oracle'):
        print(k,res[k])
    for key,v in res['counts'].items():
        if key.startswith('new') or key.endswith('/fit'):
            print(key,v)
    record('results412c.json',res)
