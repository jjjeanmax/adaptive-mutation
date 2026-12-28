"""Ordinary local aggregate requests. Logical time. No incident labels."""
from hashlib import sha256
from itertools import permutations, product
from pathlib import Path
import sys

import capture262 as t
import ordinary247c as book
from phase_request_demand_assignment import Book, Demand, Request, compare
import json
from phase_request_arrival import Call,Seen,Result
from phase_request_handler_history import FORWARD,OPEN,CATALOG,DESCRIBE
from collections import Counter
m=t.CompletionModel(json.loads(t.p.f.MODEL.read_bytes()))
rules=t.format262.table()


def trial(before, post, step):
    x=t.ContinuationHistory(m,rules)
    key='k'
    seen=()
    proof=None
    trace=[]
    for i,kind in enumerate(before+[FORWARD]*post+[0]):
        at=(i+1)*step
        q=Call('p'+str(i),key,'GET' if kind in (CATALOG,DESCRIBE) else 'POST',0,kind)
        ans=x.continuation(at,q,seen,proof=proof)
        trace.append((kind,ans.original,ans.joint))
        if not kind:
            break
        after='b' if kind==OPEN else key
        joined=kind==FORWARD and i%2==1
        proof=x.close(Result(q.token,after,200,joined),
                      True if kind==OPEN else None,access_source=kind==OPEN)
        seen=(Seen(q.token,after,at+1),)
        key=after
        book.check(not x.broken)
    return trace


def oracle(demands, parts):
    """Enumerate assignments separately from the matcher. Prefix known feasible."""
    out=set()
    for order in permutations(demands):
        if all(value in slot.parts for value,slot in zip(parts,order)):
            out.add(order[-1].token)
    return tuple(sorted(out))


def batch(key, n, conflict):
    slots=[(i,) for i in range(1,n)]
    slots.append(tuple(range(1,n+1)))
    if conflict:
        # All parts individually covered, but 1 and n require the same slot.
        slots[0]=(1,n)
        slots[-1]=tuple(range(2,n))
    demands=tuple(Demand(str(j),slot,1,100_000_000_000)
                  for j,slot in enumerate(slots,1))
    return Book(key,1,2,100_000_000_000,True,demands)


def control():
    totals=Counter()
    observations=sha256()
    rows=[]
    for no,(family,r,n,ms) in enumerate(product(book.FAMILIES,(4,6,8,12),(4,6,8),
                                                 (25,100,150,250)),1):
        gap=ms*1_000_000
        order=book.permitted(no,family,r,1)[0]
        scope=('s',str(no),'once','book','1','accumulator')
        journals=[batch(scope,n,c) for c in (False,True)]
        ledger=book.issue_book(order)
        values=[x for section in order.sections for x in ledger[section]]
        received=[]
        requests=[]
        for i in range(1,n+1):
            at=(r+i+1)*gap
            requests.append(Request(scope,1,i,str(i),i,at,at+1))
            received.append(sum(values[i-1::n]))
        expected=sum(8*(1000*no+100+20*section+7) for section in order.sections)
        book.check(sum(received)==expected and all(received))
        totals.update(jobs=1,delivered=n,reads=r,checksum=expected)
        trace=trial([OPEN]+[CATALOG]*r,n-1,gap)
        _,base,joint=trace[-1]
        observations.update(book.pack([order,trace,requests,received]))
        parts=tuple(q.part for q in requests)
        prior=tuple(requests[:-1])
        q=requests[-1]
        cut=q.received
        totals.update({f'before_{base}':1,f'joint_{joint}':1})
        for conflict,source in enumerate(journals):
            options=oracle(source.demands,parts)
            count=len(source.demands)>=n
            one=all(any(part in d.parts for d in source.demands) for part in parts)
            book.check(bool(options)!=bool(conflict))
            def classify(log, current=q):
                return compare(log,scope,1,prior,current,cut,joint)
            result=classify(source)
            book.check(result.candidates==options and result.status==(
                'compatible' if options else 'unmatched'))
            book.check(result.mask==(joint if conflict else joint|1))
            totals.update(agreed=1,count_correct=int(count==bool(options)),
                          individual_correct=int(one==bool(options)))
            name='conflict' if conflict else 'ordinary'
            totals.update({f'{name}_{result.mask}':1})
            for fault,verdict in (
                ('late',classify(source._replace(received=cut+1))),
                ('missing',classify(None)),
                ('version',classify(source._replace(revision=2))),
                ('expired',classify(source._replace(expires=cut))),
                ('unknown_part',classify(source,q._replace(part=0))),
                ('gap',classify(source._replace(complete=False)))):
                book.check(verdict.status=='unknown' and verdict.mask==joint)
                totals.update({fault:1})
            rows.append([no,family,r,n,ms,conflict,base,joint,result])
    files=(Path(__file__),Path(book.__file__),Path(t.__file__),
           Path(sys.modules[compare.__module__].__file__),
           Path(sys.modules[t.ContinuationHistory.__module__].__file__),
           Path(__file__).with_name('PLAN262F.md'),t.p.f.MODEL,t.format262.DEST)
    return dict(pins={p.name:book.digest(p.read_bytes()) for p in files},totals=totals,
                rows=rows,service=observations.hexdigest(),corporate=None,delivery=None)


if __name__=='__main__':
    book.check(sys.argv[1:] in ([],['--write']))
    result=control()
    print(t.verify_or_write(Path(__file__).with_suffix('.json'),result,bool(sys.argv[1:])))
    print(result['totals'])
