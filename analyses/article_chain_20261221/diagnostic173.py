"""Passive diagnostic of archived predictions. No tuning or model changes.

Visible-only refinements of 171 using the same evidence standard as missing
requests, continuity of service or continuity of (service, object). The 171
history rule for missing fields is unchanged. No outcomes, post-request
links or same-timestamp peers are used for selecting a forecast.
"""
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
from typing import NamedTuple

import score171 as s
from score171 import check
from phase_request_series import advance
from phase_request_corroboration import Trace
from phase_request_bridge import Record

SCORES = '641c81f4cc8e658ea5c1472b810f32a94a118ffe0719e340c4db581a8b6e6988'
RULES = ('base','chosen','missing_only','three','service','object')
OUT = s.HERE/'diagnostic173.json'


class Step(NamedTuple):
    query: object
    service: int
    tick: int
    vote: int
    missing: bool


class History(NamedTuple):
    trace: Trace = Trace()
    recent: tuple = ()

    def append(self,item):
        record = Record(item.query,item.tick,item.vote,item.missing)
        entry = None if item.missing else (item.service,item.query.resource)
        return History(self.trace.append(record), (*self.recent[-1:],entry))


EMPTY = frozenset((History(),))


def agreement(histories,item):
    # All conditions concern already closed groups and the current intake.
    def insists(feature):
        return all(len(h.recent)==2 and all(x is not None and feature(x) for x in h.recent)
                   for h in histories)
    return (all(h.trace.consecutive>=3 for h in histories),
            insists(lambda x:x[0]==item.service),
            insists(lambda x:x==(item.service,item.query.resource)))


def project(groups,lost,base,visible,chosen):
    check(len(base)==len(visible)==len(chosen))
    paths = {}
    out = {}
    for tick,batch in groups:
        updates,targets = defaultdict(list),set()
        for i,item,link in batch:
            key = item.query.before
            before,after = base[i],chosen[i]
            check(i not in out and (after==before or before==63 and after.bit_count()==1))
            hidden = i in lost
            check(visible[i]==(before if hidden else after))
            if hidden:
                check(before==63)
            history = paths.get(key,EMPTY)
            flags = agreement(history,item) if not hidden else (True,)*3
            variants = (before,after,after if hidden else before,
                        *(after if ok else before for ok in flags))
            out[i] = variants,flags
            step = Step(item.query,item.service,tick,before,hidden)
            updates[key].append((step,link))
            if key!=link.after:
                targets.add(link.after)
        for key in updates.keys()-targets:
            history = paths.pop(key,EMPTY)
            while key in updates:
                group = updates.pop(key)
                check(len(group)<=2)
                result = advance(history,tuple(group))
                check(result is not None)
                target,history = result
                if target==key:
                    break
                key = target
            paths[key] = history
        check(not updates)
    check(len(out)==len(base))
    return [out[i] for i in range(len(base))]


def compare(ref,rows,lost):
    labels = [x[3] for x in ref]
    matches = tuple(s.matching(ref,False))
    result = {}
    for j,key in enumerate(RULES):
        cell = Counter()
        values = [v[j] for v,_ in rows]
        for (masks,_),q,v in zip(rows,labels,values,strict=True):
            s.tally(cell,v,q,masks[0])
            cell['q3_right'] += int(q==3 and v==8)
            cell['q1_new_exclusion'] += int(q==1 and v!=masks[0] and not v&2)
            cell['new_quiet_error'] += int(v==1 and masks[0]!=1 and q!=0)
        cell['pairs'] = sum(values[l]==1 and values[r]==1<<q for q,l,r in matches)
        cell['pair_count'] = len(matches)
        result[key] = cell
    details = Counter()
    for i,((masks,flags),row) in enumerate(zip(rows,ref,strict=True)):
        if i not in lost and masks[0]!=masks[1]:
            q,other = row[3:5]
            name = ''.join(str(int(x)) for x in flags)
            outcome = 'right' if masks[1]==1<<q else 'excluded'
            details[f'{name}/{outcome}'] += 1
            if masks[1]==8 and q==3:
                details[f'{name}/q3_right'] += 1
            if other!=q and masks[1]==1<<other:
                details[f'{name}/boundary_prior'] += 1
    return result,details


def run(root):
    check(s.digest(s.HERE/'score171.json')==SCORES)
    summary = s.read('score171')
    d = s.forecasts()
    s.chronology.provenance(root)
    check(summary['seal']==s.PIN)
    result = {}
    for mode in s.MODES:
        totals = defaultdict(Counter)
        hist = Counter()
        for i,rec in enumerate(s.model.b.m.source(root)):
            groups = s.r.batches(s.model.b.m.incoming(rec))
            count,*trace = d['entries'][f'r08b/{i}'][1][mode]
            frozen = s.recover(trace,3)
            lost = {j for j,v in enumerate(s.r.losses(len(frozen[0]),mode,i)) if v}
            check(len(lost)==count)
            predictions = project(groups,lost,*frozen)
            numbers,patterns = compare(s.reference(rec),predictions,lost)
            for key,cell in numbers.items():
                totals[key].update(cell)
            hist.update(patterns)
        for key in RULES[:2]:
            target = summary['scores'][f'r08b/{mode}/{key}']
            check(all(target['all'][f]==totals[key][f] for f in ('total','right','excluded')))
            check(target['q3']['right']==totals[key]['q3_right'])
            check(summary['pairs'][mode+'/'+key]['all']['right']==totals[key]['pairs'])
        others = {}
        for source in (() if mode=='clean' else ('test','r06')):
            h = summary['hidden'][source+'/'+mode+'/chosen']
            others[source] = {k:h['all'][k] for k in ('gain','introduced','new_false_quiet')}
        result[mode] = dict(totals=totals, patterns=hist,missing_only_deltas=others)
    return dict(scores=SCORES,sealed=s.PIN,results=result,measured_timing=None,phase_validation=None)


def history(root):
    """Collisions on pre-issue, identity-free history before comparing labels."""
    import ident171 as projected
    d = s.forecasts()
    s.chronology.provenance(root)
    report = {}
    for mode in ('single','bursts'):
        cells = defaultdict(lambda:defaultdict(Counter))
        for i,rec in enumerate(s.model.b.m.source(root)):
            groups = s.r.batches(s.model.b.m.incoming(rec))
            count,*trace = d['entries'][f'r08b/{i}'][1][mode]
            base,visible,_ = s.recover(trace,3)
            lost = {j for j,v in enumerate(s.r.losses(len(base),mode,i)) if v}
            check(len(lost)==count)
            projections = projected.features(groups,lost)
            refs = s.reference(rec)
            for j,(b,v) in enumerate(zip(base,visible,strict=True)):
                if b==v:
                    continue
                q = refs[j][3]
                for name,pattern in projections[j].items():
                    cells[name][pattern]['right' if v==1<<q else 'excluded']+=1
        report[mode] = {k:dict(distinct=len(group),
                            collisions=sum(c['right'] for c in group.values() if c['excluded']))
                        for k,group in cells.items()}
    return report


def archived():
    """Recheck 168/171 equality and hidden-only differences by archived run."""
    import capture168t as prior
    check(s.digest(s.HERE/'score171.json')==SCORES)
    a = prior.forecasts()['entries']
    b = s.forecasts()['entries']
    check(a.keys()==b.keys())
    data = s.read('score171')
    results = defaultdict(Counter)
    for name,(unbound,entries) in a.items():
        check(unbound==b[name][0])
        source = name.split('/')[0]
        for mode,record in entries.items():
            n,*trace = b[name][1][mode]
            check(record[0]==n)
            base,visible,chosen = s.recover(trace,3)
            check(base==s.recover(record[1:],3)[2])
            p = data['per_run'][f'{name}/{mode}/chosen']
            q = data['per_run'][f'{name}/{mode}/visible']
            gains = p['gain']-q['gain']
            errors = p['introduced']-q['introduced']
            check(gains>=0 and errors>=0)
            check(sum(x!=y for x,y in zip(visible,chosen,strict=True))==gains+errors)
            results[source+'/'+mode].update(runs=1, improved=int(gains>0), harmed=int(errors>0),
                                             gains=gains,errors=errors)
    for key,c in results.items():
        if not key.endswith('/clean'):
            other = data['hidden'][key+'/chosen']
            check(other['all']['introduced']==c['errors'] and other['all']['gain']==c['gains'])
            c.update(q3_gains=other['q3']['gain'],q1_errors=other['q1']['introduced'])
    return results


if __name__=='__main__':
    if sys.argv[1:]==['--archived']:
        print(json.dumps(archived(),sort_keys=True))
        sys.exit(0)
    if sys.argv[2:]==['--history']:
        print(json.dumps(history(Path(sys.argv[1])),sort_keys=True))
        sys.exit(0)
    check(sys.argv[2:] in ([],['--write']))
    raw = json.dumps(run(Path(sys.argv[1])),sort_keys=True,indent=2)+'\n'
    if sys.argv[2:]:
        with OUT.open('x',encoding='utf-8',newline='\n') as f:
            f.write(raw)
    check(OUT.read_text(encoding='utf-8')==raw)
    print(sha256(raw.encode()).hexdigest())
