"""Counterfactual only: assume the document key is already visible on arrival."""
from hashlib import sha256
from itertools import groupby
from pathlib import Path
import sys
import json

from prepare129 import USE, read, granted, check, record
from phase_approval_scope import Document, Ledger


def updates(e,prefix):
    if e.activity==prefix+' SUBMITTED by EMPLOYEE' and e.source=='STAFF MEMBER':
        return 'submit'
    if e.activity.startswith(prefix+' REJECTED by '):
        return 'reject'
    if granted(e,prefix):
        return 'approve'
    if e.activity==USE:
        return 'use'
    return None


def current(doc,events,at,drop=None,detect=False):
    l=Ledger(doc)
    for t,batch in groupby(events,lambda x:x[0]):
        if t>=at:
            break
        changes=tuple((kind,ref) for _,kind,ref in batch)
        missing=any(r==drop for _,r in changes)
        visible=tuple(pair for pair in changes if pair[1]!=drop)
        if visible or missing and detect:
            l.advance(doc,t,visible,complete=not (missing and detect))
    x=l.query(doc,at)
    return (x.version,x.approval) if x else None


def replay(folder):
    digest=sha256()
    out={}
    docs=set()
    for name,prefix,field in (('InternationalDeclarations','Declaration','id'),
                               ('PrepaidTravelCost','Request For Payment','Rfp_id')):
        for meta,items in read(folder,name):
            # Some document views have a placeholder permit, not a real parent.
            doc=Document(meta['Permit id'],meta[field],prefix)
            check(doc not in docs,'duplicate document')
            docs.add(doc)
            history=[]
            for e in items:
                kind=updates(e,prefix)
                if kind=='use':
                    check(e.ref not in out and e.source=='SYSTEM','ambiguous request')
                    prior=[r for r in history if r[0]<e.at]
                    direct=current(doc,prior,e.at)
                    trials=[]
                    for _,removed,ref in prior:
                        trials.append([removed,current(doc,prior,e.at,ref),
                                       current(doc,prior,e.at,ref,True)])
                    anchor=[ref for _,k,ref in prior if k=='submit']
                    previous=anchor[-2] if len(anchor)>1 else None
                    record_row=[list(doc),e.ref,e.at,direct,trials,previous]
                    digest.update(json.dumps(record_row,separators=(',',':')).encode('ascii')+b'\n')
                    out[e.ref]=(direct,trials,previous)
                if kind:
                    history.append((e.at,kind,e.ref))
    check((len(docs),len(out))==(8548,8173),'unexpected coverage')
    return dict(cases=len(docs),queries=len(out),sha256=digest.hexdigest()),out


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'expected directory and optional --write')
    stamp,_=replay(Path(sys.argv[1]))
    record('direct129.json',stamp,len(sys.argv)==3)
    print(stamp)
