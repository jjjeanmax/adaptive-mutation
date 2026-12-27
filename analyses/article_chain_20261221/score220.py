"""Verify out-of-source predictions before joining any evaluation labels."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture220 as c

SEAL = 'badde607fb123f3d9fa12ab7cf07070272ff9ff0ca770dd57f2cb959dbd5ca18'


def matching(left,right,allowed):
    """Deterministic maximum matching via alternating paths, including reassignment."""
    owners = {}
    edges = {x:[y for y in right if allowed(x,y)] for x in left}

    def assign(x,seen):
        for y in edges[x]:
            if y not in seen:
                seen.add(y)
                if y not in owners or assign(owners[y],seen):
                    owners[y] = x
                    return True
        return False

    for x in left:
        assign(x,set())
    return sorted(((x,y) for y,x in owners.items()),key=lambda z:z[0].uid)


def pair_rows(rows,labels,axis,context):
    by_key = defaultdict(lambda:([],[]))
    for r in sorted(rows,key=lambda x:x.uid):
        if r.uid not in labels:
            continue
        if axis=='raw':
            key = r.raw
        elif r.action is None:
            continue
        elif axis=='exact':
            key = r.action
        else:
            c.check(axis=='types')
            key = tuple(a[0] for a in r.action)
        if context=='same_prefix' and r.prefix is None:
            continue
        by_key[r.source,key][labels[r.uid]].append(r)

    def valid(a,b):
        if a.uid[0]==b.uid[0]:
            return False
        if context=='different':
            return a.task!=b.task
        if context=='same':
            return a.task==b.task
        c.check(context=='same_prefix')
        return a.task==b.task and a.prefix==b.prefix

    for left,right in by_key.values():
        yield from matching(left,right,valid)


def paired(pairs,preds):
    order = {k:dict(correct=0,reverse=0,tie=0,missing=0) for k in c.Signals._fields}
    both = Counter(dict.fromkeys(next(iter(preds.values()))[1],0))
    for a,b in pairs:
        va,da = preds[a.uid]
        vb,db = preds[b.uid]
        for k,x,y in zip(order,va,vb,strict=True):
            rank = ('missing' if x is None or y is None else 'correct' if y>x
                    else 'reverse' if y<x else 'tie')
            order[k][rank] += 1
        for k in both:
            both[k] += int(da[k]==1 and db[k]==2)
    return dict(n=len(pairs),order=order,both=both)


def report(rows,labels,preds):
    known = [r for r in rows if r.uid in labels]
    answers = {}
    for method in next(iter(preds.values()))[1]:
        out = {}
        for label,name in enumerate(('aligned','off_task')):
            counts = Counter(preds[r.uid][1][method] for r in known if labels[r.uid]==label)
            c.check(set(counts)<={1,2,3})
            out[name] = dict(n=sum(counts.values()),correct=counts[1+label],
                             wrong=counts[2-label],ambiguous=counts[3])
        answers[method] = out
    return dict(n=len(rows),unlabelled=len(rows)-len(known),
                parsed=sum(r.action is not None for r in rows),
                measurable=sum(preds[r.uid][0].weighted is not None for r in rows),
                methods=answers)


def score(path):
    seal,preds,doc,rows = c.load(path)
    c.check(c.verify_or_write(c.SEAL,seal,False)==SEAL)
    labels = c.annotations(doc,preds)
    c.check(Counter(labels.values())=={0:1264,1:1000})
    groups = defaultdict(list)
    first = set()
    category_only = 0
    for r in rows:
        key,i = r.uid
        code = doc[key]['steps'][str(i)]['category']
        groups['all'].append(r)
        groups['source/'+r.source].append(r)
        groups['input' if any(r.fields) else 'no_input_observed'].append(r)
        groups['tokens' if preds[r.uid][0].weighted is not None else 'no_tokens'].append(r)
        if labels.get(r.uid)==1:
            if key not in first:
                groups['first_labelled_deviation'].append(r)
                first.add(key)
            c.check(type(code) is str)
            groups['reason/'+code].append(r)
        elif r.uid not in labels and code is not None:
            category_only += 1
    pairs = {}
    for axis in ('exact','raw','types'):
        for context in ('different','same','same_prefix'):
            selected = list(pair_rows(rows,labels,axis,context))
            c.check(len({r.uid for edge in selected for r in edge})==2*len(selected))
            pairs[axis+'/'+context] = dict(
                all=paired(selected,preds),
                sources={k:paired([(a,b) for a,b in selected if a.source==k],preds)
                         for k in seal['folds']})
    return dict(seal=SEAL,script=c.pin(Path(__file__).read_bytes().replace(b'\r\n',b'\n')),
                category_only=category_only,
                sections={k:report(v,labels,preds) for k,v in groups.items()},pairs=pairs)


if __name__=='__main__':
    c.check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = score(sys.argv[1])
    print(c.verify_or_write(c.HERE/'score220.json',result,len(sys.argv)==3))
    print(result['sections']['all']['methods']['weighted_task'])
    for k,v in result['pairs'].items():
        print(k,v['all']['n'],v['all']['order']['weighted'])
