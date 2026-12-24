"""Additional decision-time evidence check. The selector has no reference inputs."""
from collections import Counter,defaultdict
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score100 as audit
from score100 import (stats, START, STEP, MODES, HERE, HORIZON, PROFILES, compare, SLOTS,
                      data, streams, read, require, sha, schedule, records, visible, transitions)
from measure98 import slices,DENSE
from choice100 import choose
from bisect import bisect_right

RULES = ('control','agree','new4','keep3','both','repeat3')


def latest(batches):
    out = []
    last = -1
    for t,batch in batches:
        for event in batch:
            require(event['occurred_s']<=event['received_s']<t,'clock')
            last = max(last,event['occurred_s'])
        out.append(last)
    return out


def select(log,stamps,i,rule,base):
    """base is the first accepted reply from agree on the same prefix."""
    require(rule in RULES[1:],'rule')
    j,q = base
    if rule in ('keep3','both','repeat3') and log[i][3:5]==[3,3]:
        if rule=='repeat3' or stamps[i]>(stamps[i-1] if i else -1):
            return i,3
    if rule in ('new4','both','repeat3') and q==4 and j>i and stamps[j]==stamps[i]:
        if j==i+1 and j+1<len(log):
            j += 1
            if stamps[j]>stamps[i] and log[j][3]==4:
                return j,4
        return j,6
    return base


def evaluate(mode,truth,archive):
    prior = read(mode+'100_paired')
    require(sha(HERE/(mode+'98_trace.json'))==prior['input_sha256'],'input')
    raw = read(mode+'98_trace')['runs']
    main = {g:{m:{p:stats.blank() for p in PROFILES} for m in RULES} for g in range(4)}
    hold = {m:stats.blank() for m in RULES}
    changes = {m:{k:Counter() for k in audit.GROUPS} for m in RULES}
    comparisons = defaultdict(lambda:defaultdict(list))
    detail = Counter()
    seen = set()
    for pos,((uid,log),(run,_,batch)) in enumerate(zip(raw,streams(archive,mode),strict=True)):
        part = 'r06' if pos>=36 else 'r05'
        require(run['run_id']==uid and (part,uid) not in seen,'record')
        seen.add((part,uid))
        p,ts,qs,routine = truth[part][uid]
        when = latest(slices(batch,DENSE))
        require(len(when)==len(log),'grid')
        clock = schedule(log)
        refs = visible(batch,run['events'],ts) if pos>=36 else None
        seq = {m:[] for m in RULES}
        for i in range(len(log)):
            if pos<36 and i%4:
                continue
            t = START+STEP*i
            base = choose(log,i,'agree')
            a,v = base
            paired = None
            valid,answers = [],[]
            for m in RULES:
                j,answer = choose(log,i,'control') if m=='control' else select(log,when,i,m,base)
                target = main[i%4][m][p] if pos>=36 else hold[m]
                q,ok,mark = stats.score(target,ts,qs,t,clock[j],answer,routine,j-i,HORIZON,paired)
                if m=='control':
                    paired = mark
                if i%4 or pos<36:
                    continue
                valid.append(ok)
                answers.append(answer)
                seq[m].append((answer,clock[j]))
                if m=='agree' and a>i and v==4:
                    category = 'updated' if when[a]>when[i] else 'old'
                    detail[category+'_'+mark] += 1
                    if category=='old' and clock[a]<HORIZON:
                        detail['old_when_received_q'+str(qs[bisect_right(ts,clock[a])-1])] += 1
                if m=='new4' and a>i and v==4 and when[a]==when[i]:
                    detail['after_'+mark] += 1
                if m=='keep3' and j==i and answer==3 and base!=(j,answer):
                    detail['early3_'+mark] += 1
            if not i%4 and refs is not None and refs[i//4] is not None:
                comparisons[p,refs[i//4]][q].append((uid,i//4,routine,valid,answers))
        if pos<36:
            continue
        baseline = None
        for m,predictions in seq.items():
            calls,arrival = map(list,zip(*predictions))
            rows,counts = transitions(ts,qs,calls,arrival,baseline)
            if m=='control':
                baseline = rows
            for key,counts_ in counts.items():
                changes[m][key].update(counts_)
    require(len(seen)==252,'population')
    totals = {str(i):{m:audit.total(d) for m,d in table.items()} for i,table in main.items()}
    for m in ('control','agree'):
        for g in totals:
            require(totals[g][m]==prior['totals'][g][m],'baseline')
        require(changes[m]==prior['changes'][m],'changes')
    stable = {m:[sum(all(main[g][m][p][q]['pass_both'] for g in main)
                     for p in PROFILES) for q in range(6)] for m in RULES}
    matched = {}
    for a,b in [(0,3),(0,5),(3,5),(4,5)]:
        key = f'q{a}_q{b}'
        r = compare(comparisons,a,b,benign=a==0)
        old = r.pop('outcomes')
        r['outcomes'] = {m:old[slot] for m,slot in zip(RULES,SLOTS,strict=True)}
        matched[key] = r
        for m in ('control','agree'):
            require(r['outcomes'][m]==prior['matched'][key]['outcomes'][m],'matches')
    return dict(detail=detail,matched=matched,totals=totals,changes=changes,stable=stable,
                tables=main[0],r05={m:stats.finish(c) for m,c in hold.items()})


if __name__=='__main__':
    folder,mode,*flags = sys.argv[1:]
    require(mode in MODES,'mode')
    root = Path(folder)
    truth = {s:records(root,s) for s in ('r05','r06')}
    report = evaluate(mode,truth,data(root))
    stats.write(mode+'100_fresh',report,flags)
    print(mode,[(m,report['totals']['0'][m]['pass_both']) for m in RULES])
