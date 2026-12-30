"""Count repeated declines before a separately approved system operation.
Use only local, checksum-verified BPI 2020 files. No raw fields in output.
"""
from collections import Counter, defaultdict
from datetime import timedelta
from hashlib import sha256
from itertools import combinations
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from bpi344 import DEFAULT, DOC, DONE, USE, traces, check

STAFF = 'STAFF MEMBER'
REVIEWERS = {'SUPERVISOR','DIRECTOR','ADMINISTRATION','BUDGET OWNER','PRE_APPROVER'}


def event(e, kind):
    if e.who != STAFF:
        return None
    for op,code in (('SUBMITTED','S'),('FINAL_APPROVED','F'),('REJECTED','R')):
        if e.op == f'{kind} {op} by {e.role}':
            if code=='R':
                return 'R' if e.role in REVIEWERS else 'E' if e.role=='EMPLOYEE' else '?'
            return code if e.role in (REVIEWERS if code=='F' else {'EMPLOYEE'}) else '?'
    return None


def trip_view(folder):
    # All features for this view available from the strictly earlier permit prefix.
    seen, index, guesses = set(), {}, {}
    for case,rows in traces(folder,'PermitLog'):
        trip=case['id']
        check(trip and trip not in seen)
        seen.add(trip)
        counts=Counter()
        for e in rows:
            check(e.key not in index)
            index[e.key]=trip,e
            if e.op!=USE:
                continue
            check(e.who=='SYSTEM')
            counts.clear()
            for u in rows:
                if u.t>=e.t:
                    break
                for kind in DOC.values():
                    if event(u,kind)=='R':
                        counts[kind]+=1
            guesses[e.key]=dict(counts)
    check(len(guesses)==7541)
    return index,guesses


def adjudicate(prefix,kind):
    # Project onto submissions, final approvals and negative decisions only.
    word=[(event(e,kind),e) for e in prefix if event(e,kind)]
    if not word or word[0][0]!='S' or any(a[1].t>=b[1].t for a,b in zip(word,word[1:])):
        return None
    revisions=[]
    for symbol,e in word:
        if symbol=='S':
            revisions.append([])
        else:
            revisions[-1].append((symbol,e))
    if [a for a,_ in revisions[-1]]!=['F']:
        return None
    prior=[]
    for revision in revisions[:-1]:
        if [a for a,_ in revision] not in (['R'],['R','E']):
            return None
        prior.append(revision[0][1])
    return prior,revisions[-1][0][1],word


def compare(t,guess,truth):
    t['both']+=int(guess and truth)
    t['wrong_positive']+=int(guess and not truth)
    t['missed']+=int(not guess and truth)
    t['neither']+=int(not guess and not truth)


def audit(folder=DEFAULT):
    check(folder.resolve(strict=True).drive.upper()=='G:')
    check(sha256((HERE/'bpi344.py').read_bytes()).hexdigest()==
          '65c5ea9b700a2f5062598f30ec3e4abb3871c2558f0432a3d1aa6a3f9b7aecf5')
    index,guesses=trip_view(folder)
    summary=defaultdict(Counter)
    details=defaultdict(Counter)
    measures=defaultdict(Counter)
    observed=set()
    pairs=defaultdict(list)
    for name,kind in DOC.items():
        out=summary[name]
        for case,rows in traces(folder,name):
            queries=[r for r in rows if r.op==USE]
            check(len(queries)<=1)
            if not queries or queries[0].key not in guesses:
                continue
            q,=queries
            permit=case['Permit id']
            check(index[q.key]==(permit,q) and q.key not in observed)
            observed.add(q.key)
            out['n']+=1
            prefix=[r for r in rows if r.t<q.t]
            if any(r.t==q.t and event(r,kind) for r in rows):
                out['ties']+=1
                continue
            chain=adjudicate(prefix,kind)
            if chain is None:
                out['noncanonical']+=1
                continue
            rejected,final,word=chain
            if any(index.get(e.key)!=(permit,e) for _,e in word):
                out['missing_link']+=1
                continue
            num=len(rejected)
            out['assessable']+=1
            out[f'rejections_{num}']+=1
            # Only retrospectively confirm the later system record. No
            # result filter applied when evaluating evidence at the request.
            later=[r for r in rows if r.op==DONE]
            ok=(len(later)==1 and later[0].who=='SYSTEM' and q.t<later[0].t
                and index.get(later[0].key)==(permit,later[0]))
            out['handled']+=int(ok)
            truth=num>=2
            d=details['repeat' if truth else 'one' if num else 'none']
            d.update(n=1,handled=int(ok),approval_before_1s=int(q.t-final.t>timedelta(seconds=1)),
                     approval_before_60s=int(q.t-final.t>timedelta(seconds=60)))
            if truth:
                out['repeat_handled']+=int(ok)
                out['repeat']+=1
                out['different_roles']+=int(len({r.role for r in rejected})>1)
            decisions=guesses[q.key]
            compare(measures['permit'],sum(decisions.values())>=2,truth)
            compare(measures['permit_and_kind'],decisions.get(kind,0)>=2,truth)
            compare(measures['document_all_negative_events'],
                    sum(s in ('R','E') for s,_ in word)>=2,truth)
            pairs[permit].append((q,kind,num,ok,final))
    check(observed==guesses.keys())
    comparisons=Counter()
    distinct_trips, distinct_documents, distinct_repeats=set(),set(),set()
    for permit,rows in pairs.items():
        for left,right in combinations(rows,2):
            q,kind,i,ok,f=left
            r,other,j,done,g=right
            if not (ok and done and q.t!=r.t and q[2:]==r[2:]):
                continue
            comparisons['complete']+=1
            if min(i,j)==0 and max(i,j)>=2:
                distinct_trips.add(permit)
                distinct_documents.update((q.key,r.key))
                distinct_repeats.add(q.key if i else r.key)
                comparisons['zero_and_repeat']+=1
                comparisons['same_kind']+=int(kind==other)
                comparisons['both_authorized_before_first']+=int(max(f.t,g.t)<min(q.t,r.t))
    comparisons.update(distinct_trips=len(distinct_trips),distinct_documents=len(distinct_documents),
                       distinct_repeats=len(distinct_repeats))
    return dict(by_log=summary,details=details,history_tests=measures,pairs=comparisons)


if __name__=='__main__':
    check(len(sys.argv)==1)
    print(json.dumps(audit(),sort_keys=True,indent=2))
