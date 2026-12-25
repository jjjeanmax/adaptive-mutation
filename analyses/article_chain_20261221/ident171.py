"""Passive identifiability and pair selection audit, archive r08b only.

The query projection never receives reference data, object names, status,
payload size, same-tick peers, or the link closing the current request.
Do not interpret empirical majority bounds as measured predictive accuracy.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys
from typing import NamedTuple

import score170 as s
from score170 import check, digest, HERE, MODES
from phase_request_series import advance


class Token(NamedTuple):
    query: object
    service: int | None


class Tail(NamedTuple):
    rows: tuple = ()

    def append(self, item):
        return Tail((*self.rows[-2:], visible(item)))


def visible(item):
    return (None, None) if item.service is None else (item.query.method, item.service)


def code(rows, services):
    if not services:
        return tuple(v for v,_ in rows)
    # Opaque service IDs are compared only for equality within this short view.
    names = {}
    return tuple((v, None if k is None else names.setdefault(k,len(names))) for v,k in rows)


def features(groups, lost):
    paths = {}
    used, closed = set(), set()
    result = {}
    last = -1
    for tick, batch in groups:
        check(tick > last and batch)
        last = tick
        rows = [(i,Token(c.query, None if i in lost else c.service),link)
                for i,c,link in batch]
        for i,item,_ in rows:
            name = item.query.before
            check(name not in closed and i not in result and item.query.request not in used)
            used.add(item.query.request)
            histories = paths.get(name,(Tail(),))
            now = visible(item)
            # d is the number of earlier calls retained, not a number of runs.
            result[i] = {k+str(d):frozenset(
                code((*h.rows,now)[-1-d:],k=='s') for h in histories)
                for k in ('m','s') for d in range(0 if k=='m' else 1,4)}
        # Only after all estimates at this time may the server links take effect.
        pending, targets = defaultdict(list),set()
        for _,item,link in rows:
            name = item.query.before
            check(item.query.request == link.request)
            if name != link.after:
                check(link.after not in targets|closed and link.after not in paths)
                targets.add(link.after)
            pending[name].append((item,link))
        done = set()
        for name in pending.keys()-targets:
            history = paths.pop(name,(Tail(),))
            while name in pending:
                check(name not in done)
                done.add(name)
                step = advance(history,tuple(pending[name]))
                check(step is not None)
                target,history = step
                if target == name:
                    break
                closed.add(name)
                name = target
            paths[name] = history
        check(done==pending.keys())
    return result


def bound(hist, classes):
    cells = shared = n = errors = supporting = 0
    totals = [0]*len(classes)
    for count in hist.values():
        sizes = [count[q] for q in classes]
        if sum(sizes)==0:
            continue
        totals = [a+b for a,b in zip(totals,sizes,strict=True)]
        cells += 1
        n += sum(sizes)
        if sum(sizes) > max(sizes):
            shared += 1
            supporting += sum(sizes)
            errors += sum(sizes)-max(sizes)
    return dict(n=n, totals=totals, signatures=cells, shared=shared, mixed_rows=supporting,
                min_errors=errors, max_correct=n-errors)


def contrasts(hist):
    result = {'all':bound(hist,range(6))}
    for a,b in [(0,i) for i in range(1,6)]+[(3,5)]:
        result[f'q{a}q{b}'] = bound(hist,(a,b))
    return result


def account(cell,truth,value):
    cell['n'] += 1
    cell['right'] += int(value == 1<<truth)
    cell['excluded'] += int(not (value & (1<<truth)))
    cell['unknown'] += int(value != 1<<truth and bool(value & (1<<truth)))


def pair_bounds(cell, nleft, nright, good_left, good_right, actual):
    """Extreme correct-pair counts over all maximum-cardinality matchings."""
    n = min(nleft,nright)
    lo = max(0, n-(nleft-good_left)-(nright-good_right))
    hi = min(good_left,good_right)
    check(lo <= actual <= hi <= n)
    cell.update(n=n,lo=lo,hi=hi,actual=actual,
                variable_cells=int(lo!=hi), cells=1)


def balanced(hist):
    """Exact binary max-min correct fraction. Also test the 80/5 gate.

    For the unconstrained bound, a correct singleton is always preferable
    to a nonsingleton on either class. With exclusion limits, allowing
    ambiguity may help, so the second DP keeps a third option.
    """
    pairs = [(row[3],row[5]) for row in hist.values() if row[3]+row[5]]
    a,b = sum(x for x,_ in pairs),sum(y for _,y in pairs)
    if not a or not b:
        return None
    best = {0:0}
    allowed = {(0,0):{0:0}}
    for x,y in pairs:
        nxt = {}
        for j,i in best.items():
            nxt[j] = max(nxt.get(j,0),i+x)
            nxt[j+y] = max(nxt.get(j+y,0),i)
        best = nxt
        # Spend up to floor(5%) exclusions from each phase separately.
        nxt = defaultdict(dict)
        for (u,v),states in allowed.items():
            for j,i in states.items():
                for cost,k,l in [((u,v),j,i),((u,v+y),j,i+x),((u+x,v),j+y,i)]:
                    if 20*cost[0]<=a and 20*cost[1]<=b:
                        nxt[cost][k] = max(nxt[cost].get(k,0),l)
        allowed = nxt
    def optimum(states):
        _,_,i,j = max((min(i*b,j*a),i*b+j*a,i,j) for j,i in states)
        return dict(q3_right=i,q5_right=j,passes_80=5*i>=4*a and 5*j>=4*b)
    return dict(q3_n=a,q5_n=b,binary=optimum(best.items()),
                limited=optimum(pair for states in allowed.values() for pair in states.items()))


def delta_range(x,y):
    # Each side is split into positions never correct, newly correct, and
    # already correct. A gain requires two successes, at least one new.
    n = min(sum(x),sum(y))
    return (max(0,n-x[0]-y[0]-min(x[2],y[2])),
            min(n,x[1]+x[2],y[1]+y[2],x[1]+y[1]))


def paired_delta(cell,left,right,q,old,new):
    def split(ids, truth):
        counts = [0,0,0]
        for j in ids:
            before,after = old[j]==truth,new[j]==truth
            check(not before or after)
            counts[int(before)+int(after)] += 1
        return counts
    lo,hi = delta_range(split(left,1),split(right,1<<q))
    actual = sum(int(new[l]==1 and new[r]==1<<q)-int(old[l]==1 and old[r]==1<<q)
                 for l,r in zip(left,right))
    check(lo<=actual<=hi)
    cell.update(lo=lo,hi=hi,actual=actual,n=min(len(left),len(right)))


def audit_selection(refs,pairs,masks,out,baseline=None):
    # Reconstruct the old eligibility classes *only* for adjudication.
    # This branch never sends their keys or memberships to features().
    options = defaultdict(lambda:([],[]))
    for j,row in enumerate(refs):
        _,_,actor,_,_,_,phase,epoch,signature,_ = row
        if phase and signature[2:4]==('GET',200):
            options[phase,epoch,signature][int(actor=='agent')].append(j)
    expected = []
    for (q,_,_), (a,b) in options.items():
        n = min(len(a),len(b))
        if not n:
            continue
        expected.extend((q,l,r) for l,r in zip(a,b))
        actual = sum(masks[l]==1 and masks[r]==1<<q for l,r in zip(a,b))
        for mode, left, right in [('fixed',a[:n],b[:n]),('eligible',a,b)]:
            for label in ('all',f'q{q}'):
                if baseline is not None:
                    paired_delta(out['gain/'+mode+'/'+label],left,right,q,baseline,masks)
                pair_bounds(out[mode+'/'+label],len(left),len(right),
                            sum(masks[j]==1 for j in left),
                            sum(masks[j]==1<<q for j in right),actual)
    check(sorted(expected)==sorted(pairs))


def audit(root):
    current,old = s.forecasts(),s.driver.forecasts()
    s.chronology.provenance(root)
    saved = s.read('score170')
    check(saved['seal']==s.PIN)
    distribution = defaultdict(Counter)
    tables = defaultdict(lambda:defaultdict(Counter))
    obs = defaultdict(Counter)
    pairing = defaultdict(lambda:defaultdict(Counter))
    equal = defaultdict(Counter)
    support = defaultdict(lambda:defaultdict(set))
    losses = Counter()
    for i,record in enumerate(s.model.b.m.source(root)):
        groups = s.r.batches(s.model.b.m.incoming(record))
        refs = s.reference(record)
        labels = [r[3] for r in refs]
        ordered = [r[4] if tag=='before' else r[3] for tag,r in
                   zip(s.chronology.ordering(record),refs,strict=True)]
        pairs = list(s.matching(refs,False))
        selected = {v for _,l,r in pairs for v in (l,r)}
        check(len(selected)==2*len(pairs))
        for j,q in enumerate(labels):
            d = distribution[f'q{q}']
            d.update(n=1,selected=int(j in selected),edge=int(refs[j][5]),
                     selected_edge=int(j in selected and refs[j][5]),
                     selected_different=int(j in selected and q!=ordered[j]))
        for mode in MODES:
            lost = {j for j,x in enumerate(s.r.losses(len(refs),mode,i)) if x}
            signatures = features(groups,lost)
            check(signatures==features([(t,s.c.c.rename(g)) for t,g in groups],lost))
            check(len(refs)==len(signatures))
            n,*trace = current['entries'][f'r08b/{i}'][1][mode]
            k,*prior = old['entries'][f'r08b/{i}'][1][mode]
            check(n==k==len(lost))
            losses[mode] += n
            base,_,new = s.recover(trace,3)
            check(s.recover(prior,3)[2]==base)
            for name,masks in (('168',base),('170',new)):
                tag = mode+'/'+name
                audit_selection(refs,pairs,masks,pairing[tag],base if name=='170' else None)
                for j,q in enumerate(labels):
                    group = 'selected' if j in selected else 'other'
                    for key in ('all',f'q{q}'):
                        account(obs[f'{tag}/{group}/{key}'],q,masks[j])
                        account(obs[f'{tag}/full/{key}'],q,masks[j])
                        if j in lost:
                            account(obs[f'{tag}/lost/{key}'],q,masks[j])
            for j,q in enumerate(labels):
                group = 'selected' if j in selected else 'other'
                for key,codeword in signatures[j].items():
                    tag = mode+'/'+key
                    tables[tag+'/full'][codeword][q] += 1
                    tables[tag+'/'+group][codeword][q] += 1
                    tables[tag+'/ordered'][codeword][ordered[j]] += 1
                    if not refs[j][5]:
                        tables[tag+'/outside'][codeword][q] += 1
                    if j in lost:
                        tables[tag+'/lost'][codeword][q] += 1
                    support[tag][codeword].add(i)
            for q,left,right in pairs:
                for key,a in signatures[left].items():
                    b = signatures[right][key]
                    for label in ('all',f'q{q}'):
                        cell = equal[f'{mode}/{key}/{label}']
                        cell.update(n=1,same=int(a==b),
                                    different_same_after_order=int(a==b and ordered[left]!=ordered[right]),
                                    both_right168=int(base[left]==1 and base[right]==1<<q),
                                    both_right170=int(new[left]==1 and new[right]==1<<q),
                                    same_right168=int(a==b and base[left]==1 and base[right]==1<<q),
                                    same_right170=int(a==b and new[left]==1 and new[right]==1<<q))
    summary = {k:contrasts(v) for k,v in tables.items()}
    for k,hist in tables.items():
        summary[k]['q3q5']['fair'] = balanced(hist)
    for tag,cells in support.items():
        summary[tag+'/full']['all']['multiple_runs'] = sum(len(v)>1 for v in cells.values())
    for mode in MODES:
        for name,field in [('168','base'),('170','chosen')]:
            k = mode+'/'+name
            for key in ('all',*(f'q{q}' for q in range(6))):
                cell = obs[f'{k}/full/{key}']
                peer = saved['scores'][f'r08b/{mode}/{field}'][key]
                check(peer['total']==cell['n'] and peer['right']==cell['right']
                      and peer['excluded']==cell['excluded'])
            check(pairing[k]['fixed/all']['n']==328 and
                  pairing[k]['fixed/all']['actual']==saved['pairs'][mode+'/'+field]['all']['right'])
        check(summary[mode+'/m0/full']['all']['n']==6088)
    return dict(pins=dict(script=digest(Path(__file__)),old=s.driver.PIN,current=s.PIN,
                          comparison=digest(HERE/'score170.json')),distribution=distribution,
                losses=losses,cells=summary,pairs=pairing,equal=equal,answers=obs,
                receipt_measured=False,corporate_validation=None)


if __name__=='__main__':
    s.save('ident171',audit(Path(sys.argv[1])),sys.argv[2:])
