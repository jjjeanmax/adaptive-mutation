"""Check the direct-key assumption separately from true availability and delivery."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import sys
import json

from prepare129 import USE, freeze, read, record, check
from document129 import replay
from score129 import outcome, basis, comparisons
from phase_monitor import STEP, FIRST


def window():
    result={}
    for s in ('128','128b'):
        folder=Path(__file__).parent
        lines=(folder/('receiver'+s)/('truth'+s+'.jsonl')).read_bytes().replace(b'\r\n',b'\n')
        pin=json.loads((folder/('receiver'+s+'_result.json')).read_bytes())['source']['sha256_lf'][1]
        check(sha256(lines).hexdigest()==pin,'duration archive drift')
        d=[e['end']-e['start'] for line in lines.splitlines() for e in json.loads(line)]
        check(len(d)==12800 and min(d)>0,'incomplete clocks')
        result[s]=dict(n=len(d),maximum_ns=max(d),before_first=sum(v<=FIRST*STEP for v in d),
                       before_step=sum(v<=STEP for v in d),first_ns=STEP*FIRST)
    return result


def compare(folder):
    stamp,direct=replay(folder)
    record('direct129.json',stamp,False)
    summary,base=freeze(folder)
    record('frozen129.json',summary,False)
    previous,_=comparisons(folder,base)
    count=Counter(x[0] for x in base.values())
    original={}
    for m,events in read(folder,'PermitLog'):
        for r in events:
            original[r.ref]=(m['id'],r)
    groups=defaultdict(Counter)
    losses=defaultdict(Counter)
    for name,prefix in [('PrepaidTravelCost','Request For Payment'),('InternationalDeclarations','Declaration')]:
        for m,events in read(folder,name):
            by_id={e.ref:e for e in events}
            for e in events:
                if e.activity!=USE:
                    continue
                x,trials,older=direct.pop(e.ref)
                target,why,submits=basis(events,prefix,e.at)
                expected=None
                if target:
                    # Independent of the ledger state, from the document's final approval.
                    submitted=max((z for z in events if z.activity==prefix+' SUBMITTED by EMPLOYEE'
                                   and z.at<by_id[target].at),key=lambda z:z.at)
                    expected=(submitted.ref,target)
                groups_used=['all',name]
                if e.ref in base:
                    check(previous[e.ref][0]==target,'changed reference')
                    scope,_,answers,_,_=base[e.ref]
                    groups_used+=['on_parent','multi' if count[scope]>1 else 'single']
                    if target:
                        groups_used.append('latest_'+outcome(target,answers[0]))
                else:
                    groups_used.append('outside')
                if submits>1:
                    groups_used.append('resubmitted')
                for g in groups_used:
                    row=groups[g]
                    row['total']+=1
                    row[outcome(expected,x)]+=1
                    if not expected and x:
                        row['no_reference_has_link']+=1
                    if x and all(original.get(i)==(m.get('Permit id'),by_id[i]) for i in [*x,e.ref]):
                        row['cross_checked']+=1
                    if older:
                        row['older_submissions']+=1
                        row['older_would_match']+=bool(x and older==x[0])
                for kind,hidden,reported in trials:
                    for k in ('all',kind):
                        for mode,value in [('silent',hidden),('reported',reported)]:
                            losses[mode+'_'+k][outcome(expected,value)]+=1
    check(not direct,'missing request')
    return dict(stamp=stamp,groups=groups,losses=losses,clock=window())


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'expected directory and optional --write')
    data=compare(Path(sys.argv[1]))
    record('result129b.json',data,len(sys.argv)==3)
    print(json.dumps(data))
