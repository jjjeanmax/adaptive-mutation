"""Recheck the original control with its actual calls and a separate ledger.

The opposite labels are artificial counterexamples to identifiability,
not independently verified incidents.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import request139 as p
from request139 import Query, RunHistory, Completion, check, digest, save, read, HERE, LAB
from phase_request_routine import Work, include_routine


def enroll(width):
    # A separate construction before issuing any calls. Register short-lived work.
    return tuple(Work('s','task',Query(str(seq),'a',seq%width,'POST'),
                      'inbox',1,100) for seq in range(12,16))


def observe(width,miss,model):
    history = RunHistory('lineage')
    index = {}
    for j in range(16):
        resource = (j%width)
        call = Query(str(j),'a',index.setdefault(resource,len(index)),'GET' if j<12 else 'POST')
        x = history.snapshot(j,call)
        check(x is not None)
        if j>=12:
            current = Work('s','task',call,'inbox',j,100)
            yield current,p.predict_pair(*model,x)
        history.commit(j,(Completion(call,'a',404 if miss and j==6 else 200),),complete=True)
        check(history.valid)


def controls(doc):
    yield 'match',doc
    yield 'lost',None
    yield 'session',doc._replace(session='other')
    yield 'task',doc._replace(task='other')
    yield 'destination',doc._replace(destination='other')
    yield 'expired',doc._replace(expires=2)
    for field,value in (('request','other'),('before','other'),('resource',99),('method','GET')):
        yield field,doc._replace(invocation=doc.invocation._replace(**{field:value}))


def score():
    original = read('result139')['controls']
    model = p.models()
    stats = defaultdict(Counter)
    samples = []
    for width in (3,12):
        for miss in (False,True):
            registry = enroll(width)
            for j,(doc,(actual,answers)) in enumerate(zip(registry,observe(width,miss,model),strict=True)):
                check(doc[:4]==actual[:4] and doc.invocation is not actual.invocation)
                check(list(answers)==original[f'{width}/{miss}'][j])
                check(actual.invocation.request==str(12+j) and actual.invocation.resource==(12+j)%width)
                for case,ledger in controls(doc):
                    for name,mask in zip(p.VARIANTS,answers,strict=True):
                        answer = include_routine(mask,ledger,actual,actual.registered+1,actual.registered+2,live=True)
                        check(answer==(mask|1 if case=='match' else mask))
                        if case=='match':
                            samples.append([width,miss,actual.invocation,name,mask,answer])
                        # Same primary observations under two different synthetic task labels.
                        # Neither secondary label is available to the estimator.
                        for q in (0,2,4):
                            row = stats[f'{name}/{case}/{q}']
                            row['n'] += 1
                            row['right'] += int(answer==1<<q)
                            row['excluded'] += int(not answer&(1<<q))
                            row['ambiguous'] += int(answer.bit_count()>1)
                            row['included'] += int(bool(answer&(1<<q)))
                            row['removed'] += int(bool(mask&(1<<q)) and not answer&(1<<q))
    check(len(samples)==32 and len(stats)==60)
    for cell in stats.values():
        check(cell['n']==16 and cell['removed']==0)
    return dict(pins=[digest(Path(__file__)),digest(HERE/'result139.json'),
                      digest(LAB/'phase_request_routine.py')],calls=samples,counts=stats)


if __name__=='__main__':
    data = score()
    print({k:dict(v) for k,v in data['counts'].items() if k.startswith('run/match')})
    save('result139e',data,sys.argv[1:])
