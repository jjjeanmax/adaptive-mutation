"""Check a prior submission key against an earlier second-view event.

Both files come from the same system. The mapping from event ID to document
is retrospective and therefore assumed, never inferred available in production.
The check uses submission events only. It never uses the reference approval.
"""
from collections import Counter,defaultdict
from pathlib import Path
import json
import sys

from prepare129 import USE, read, check, record
from document129 import current, updates, Document
from score129 import outcome, basis
from lag129 import SHIFTS, perturb


def witnessed(doc,submitted,copies,at,delay):
    eligible=[e for e in submitted if e.at+delay<at and copies.get(e.ref)==(doc.session,e)]
    if not eligible:
        return None
    t=max(e.at for e in eligible)
    latest=[e.ref for e in eligible if e.at==t]
    return latest[0] if len(latest)==1 else None


def guard(value,version):
    return value if value and value[0]==version else None


def compare(folder):
    copies={}
    for m,events in read(folder,'PermitLog'):
        for r in events:
            if r.activity.endswith(' SUBMITTED by EMPLOYEE'):
                check(r.ref not in copies,'duplicate submission ID')
                copies[r.ref]=(m['id'],r)
    cases=defaultdict(Counter)
    for name,prefix,field in [('PrepaidTravelCost','Request For Payment','Rfp_id'),
                              ('InternationalDeclarations','Declaration','id')]:
        for meta,rows in read(folder,name):
            doc=Document(meta['Permit id'],meta[field],prefix)
            history,submitted=[],[]
            for e in rows:
                kind=updates(e,prefix)
                if kind=='submit':
                    submitted.append(e)
                if kind=='use':
                    for delay in SHIFTS:
                        for mode in ('all','approval','revisions'):
                            trace=perturb(history,delay,mode)
                            available={ref for t,k,ref in trace if t<e.at}
                            eligible=[item for item in history if item[2] in available]
                            direct=current(doc,trace,e.at)
                            ordered=current(doc,eligible,e.at)
                            clean=witnessed(doc,submitted,copies,e.at,0)
                            shared=witnessed(doc,submitted,copies,e.at,delay if mode!='approval' else 0)
                            forecasts=[(base,guard(base,clean),guard(base,shared))
                                       for base in (direct,ordered)]
                            target,_,_=basis(rows,prefix,e.at)
                            expected=None
                            if target:
                                expected=(max((a for a in submitted if a.at<e.at),key=lambda a:a.at).ref,target)
                            for variant,values in zip(('arrival','reorder'),forecasts,strict=True):
                                for channel,x in zip(('base','current','shared'),values,strict=True):
                                    c=cases[f'{variant}_{channel}_{mode}_{delay}']
                                    c[outcome(expected,x)]+=1
                                    c['total']+=1
                                    if expected is None and x:
                                        c['unverified_pointer']+=1
                if kind:
                    history.append((e.at,kind,e.ref))
    for variant,filename in [('arrival','lag129_result.json'),('reorder','lag_recheck129_result.json')]:
        source=json.loads((Path(__file__).parent/filename).read_bytes())
        for mode in ('all','approval','revisions'):
            for delay in SHIFTS:
                k=mode+'_'+str(delay)
                raw=source.get('results',source)['all_'+k]
                for outcome_name in ('matched','wrong','unresolved','unknown'):
                    observed=cases[variant+'_base_'+k][outcome_name]
                    check(observed==raw.get(outcome_name,0),
                          f'different base {variant} {k} {outcome_name} {observed} vs {raw.get(outcome_name,0)}')
    return cases


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'expected directory and optional --write')
    result=compare(Path(sys.argv[1]))
    record('version129_result.json',result,len(sys.argv)==3)
    print({k:v for k,v in result.items() if k.endswith(('revisions_86400','revisions_3600','_all_0'))})
