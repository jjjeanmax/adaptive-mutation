"""Retrospective sensitivity to approval availability, in integer seconds.

This is a stress test of event ordering. The archive has no receipt timestamps.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

from prepare129 import USE, read, check, record
from document129 import current, updates, Document
from score129 import outcome, basis

SHIFTS=(0,1,60,3600,86400)


def perturb(history,lag,mode):
    if mode=='all':
        delayed={'submit','approve','reject'}
    elif mode=='approval':
        delayed={'approve'}
    elif mode=='revisions':
        delayed={'submit','reject'}
    else:
        raise ValueError('unknown channel')
    return sorted((t+lag if k in delayed else t,k,r) for t,k,r in history)


def compare(folder):
    cases=defaultdict(Counter)
    samples=Counter()
    for name,prefix,field in [('PrepaidTravelCost','Request For Payment','Rfp_id'),
                              ('InternationalDeclarations','Declaration','id')]:
        for meta,rows in read(folder,name):
            doc=Document(meta['Permit id'],meta[field],prefix)
            history=[]
            for e in rows:
                kind=updates(e,prefix)
                if kind=='use':
                    target,reason,submissions=basis(rows,prefix,e.at)
                    expected=None
                    if target is not None:
                        submission=max((a for a in rows if a.at<e.at and
                                        a.activity==prefix+' SUBMITTED by EMPLOYEE'),key=lambda a:a.at)
                        expected=(submission.ref,target)
                    for delay in SHIFTS:
                        for mode in ('all','approval','revisions'):
                            trace=perturb(history,delay,mode)
                            x=current(doc,trace,e.at)
                            result=outcome(expected,x)
                            for group in (['all','repeat'] if submissions>1 else ['all']):
                                c=cases[f'{group}_{mode}_{delay}']
                                c[result]+=1
                                c['n']+=1
                                if x and expected:
                                    c['version_error']+=x[0]!=expected[0]
                                    c['approval_error']+=x[1]!=expected[1]
                                if expected is None and x:
                                    c['unverified_pointer']+=1
                    samples[reason]+=1
                if kind:
                    history.append((e.at,kind,e.ref))
    check(sum(samples.values())==8173,'requests changed')
    return dict(results=cases,reference=samples)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'expected directory and optional --write')
    result=compare(Path(sys.argv[1]))
    record('lag129_result.json',result,len(sys.argv)==3)
    print(result['reference'])
    for k,c in result['results'].items():
        if k.startswith('all'):
            print(k,c['matched'],c['wrong'],c['unresolved'],c['unknown'],
                  c['version_error'],c['approval_error'])
