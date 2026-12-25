"""Check a frozen pointer against the request's other document projection."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json

from prepare129 import USE, METHODS, read, granted, freeze, record, check


def basis(events,kind,at):
    # No timestamp tie can be resolved using the serialization order.
    submitted = [e.at for e in events if e.activity==kind+' SUBMITTED by EMPLOYEE'
                 and e.at<=at]
    if not submitted:
        return None,'no_submission',0
    start = max(submitted)
    cycle = [e for e in events if start<=e.at<=at]
    approvals = [e for e in cycle if granted(e,kind)]
    count = len(submitted)
    if start==at or submitted.count(start)>1:
        return None,'submission_tied',count
    if any(e.activity.startswith(kind+' REJECTED by ') for e in cycle):
        return None,'rejected',count
    if len(approvals)!=1:
        return None,'nonunique_or_missing',count
    if approvals[0].at in (start,at):
        return None,'approval_tied',count
    return approvals[0].ref,'verified',count


def comparisons(folder,decisions):
    sources = [('PrepaidTravelCost','Request For Payment','advance'),
               ('InternationalDeclarations','Declaration','claim')]
    seen, audit = {},Counter()
    for name,kind,group in sources:
        for meta,events in read(folder,name):
            for e in events:
                if e.activity!=USE:
                    continue
                if e.ref not in decisions:
                    audit[group+'_outside']+=1
                    continue
                check(e.ref not in seen,'multiple documents for request')
                scope,original,*_ = decisions[e.ref]
                check(meta.get('Permit id')==scope and e==original,'request scope or event changed')
                target,why,submissions = basis(events,kind,e.at)
                audit[group+'_'+why] += 1
                seen[e.ref] = target,group,submissions
    check(seen.keys()==decisions.keys(),'missing projection')
    return seen,dict(audit)


def outcome(target,guess):
    if target is None:
        return 'unknown'
    if guess is None:
        return 'unresolved'
    return 'matched' if guess==target else 'wrong'


def report(folder):
    summary,decisions = freeze(folder)
    record('frozen129.json',summary,False)
    refs,audit = comparisons(folder,decisions)
    reasons = Counter()
    count = Counter(v[0] for v in decisions.values())
    stats = defaultdict(lambda:defaultdict(Counter))
    errors = defaultdict(set)
    decisions_by_method = defaultdict(Counter)
    for request,(parent,event,guesses,reason,batch) in decisions.items():
        target,doc,submits = refs[request]
        reasons[reason]+=1
        groups = ['all',doc,'multi' if count[parent]>1 else 'single']
        if batch>1:
            groups.append('simultaneous')
        if submits>1:
            groups.append('resubmitted')
        for k,g in zip(METHODS,guesses,strict=True):
            result = outcome(target,g)
            decisions_by_method[k][result] += 1
            for group in groups:
                row = stats[group][k]
                row[result] += 1
                row['total'] += 1
                if result=='wrong':
                    errors[group,k].add(parent)
                if target is None and g is not None:
                    row['unverified_pointer'] += 1
                if target is not None and g==target and guesses[0]==target:
                    row['retained'] += 1
                if target is not None and g==target and guesses[0]!=target:
                    row['gain'] += 1
                if g is not None and g!=target and target is not None and guesses[2]==target:
                    row['wrong_from_pool_match'] += 1
    for group,methods in stats.items():
        for k,row in methods.items():
            row['parents_with_error'] = len(errors[group,k])
    accepted = {group:(stats[group]['pool']['wrong']<stats[group]['latest']['wrong'] and
                       100*stats[group]['pool']['retained']>=95*stats[group]['latest']['matched'])
                for group in ('all','multi')}
    return dict(input=summary,reference=audit,counts=decisions_by_method,
                reasons=reasons,groups=stats,keep=accepted)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'expected directory and optional --write')
    result = report(Path(sys.argv[1]))
    record('result129.json',result,len(sys.argv)==3)
    print(json.dumps({k:v for k,v in result.items() if k not in ('groups','input')}))
