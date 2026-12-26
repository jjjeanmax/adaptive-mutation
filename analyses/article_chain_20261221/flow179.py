"""Descriptive audit of closed server evidence. No active service or controller."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
import sys

import measure138 as m
import recover141 as support
import reference_order146 as order
import score141b as prev
import score178 as s
from prepare135 import HERE, check, digest, read, save
from score135 import UNIT


def classify(past, obj, method):
    """Only events committed before this timestamp can witness a past flow."""
    if len(past)!=1 or obj is None or method!='GET':
        return 'outside'
    prior,verb,confirmed = past[0]
    if prior is None or verb!='GET' or obj[0]!=prior[0] or obj==prior:
        return 'outside'
    return 'flow' if confirmed else 'other'


def project(rows, evidence, hidden=frozenset(), *, reverse=False, reset=False):
    """One history per input key. Close disjoint chains after the entire group.

    'reset' is the ablation that drops history across any confirmed key change.
    A missing object never falls back to an older visible GET.
    """
    seen, retired, latest = set(),set(),{}
    outputs = {}
    totals = Counter()
    end = -1
    for tick,batch in groupby(rows,lambda row:row[0]):
        check(tick>end)
        end = tick
        items = list(batch)
        pending = defaultdict(list)
        for _,(request,before,obj,method),_ in reversed(items) if reverse else items:
            check(request not in seen and before not in retired)
            seen.add(request)
            outputs[request] = classify(latest.get(before,()),
                                        None if request in hidden else obj,method)
        # Current status, after-key and evidence are unavailable above.
        for _,(request,before,obj,method),(after,_) in items:
            match = evidence.get((request,before,after,obj[0]))==('flow',True)
            pending[before].append((after,(None if request in hidden else obj,method,match)))
        targets = set()
        for before,group in pending.items():
            changes = [k for k,_ in group if k!=before]
            check(len(changes)<=1 and len(group)<=2)
            for k in changes:
                check(k not in targets and k not in retired and k not in latest)
                targets.add(k)
        totals['changes'] += len(targets)
        totals['same_tick_new_key'] += len(targets & pending.keys())
        for key in pending.keys()-targets:
            while key in pending:
                group = pending.pop(key)
                after = next((k for k,_ in group if k!=key),key)
                latest.pop(key,None)
                if key==after or not reset:
                    latest[after] = tuple(record for _,record in group)
                if key==after:
                    break
                retired.add(key)
                key = after
        check(not pending)
    return [outputs[call[0]] for _,call,_ in rows],totals


def archived_141():
    """Only the fully observed 141 baseline and frozen long refinement."""
    check(digest(HERE/'transitions141.json')==prev.PIN)
    t = read('transitions141')
    check(t['pins']==prev.tr.pins())
    tape = prev.p.unpack(t['tape'])
    check(prev.p.sha256(prev.p.pack(tape)).hexdigest()==t['sha256'])
    partial = prev.s.b.tape()
    return [(tuple(row[0] for row in partial[f'r08b/{i}']['clean']),
             tuple(row[1] for row in tape[f'clean/both/{i}'])) for i in range(12)]


def frozen_178(entries, labels_count, i, mode):
    count,*trace = entries[mode]
    lost = tuple(s.c.r.losses(labels_count,mode,i))
    check(sum(lost)==count)
    columns = dict(zip(s.NAMES,s.c.recover(trace,len(s.NAMES)),strict=True))
    return lost,{name:columns[name] for name in ('repeat','active')}


def quality(cell,mask,q):
    check(type(mask) is int and 0<mask<64)
    cell.update(n=1,right=int(mask==1<<q),excluded=int(not mask & (1<<q)),
                ambiguous=int(mask.bit_count()>1),
                can_narrow_q5=int(mask.bit_count()>1 and bool(mask & 32)),
                ambiguous_includes_truth=int(mask.bit_count()>1 and bool(mask & (1<<q))),
                wrong_single=int(mask.bit_count()==1 and mask!=1<<q))


def trial(cell,mask,q):
    """Potential q5 refinement only where a strictly visible witness was found."""
    truth = 1<<q
    change = mask!=32 and bool(mask & 32)
    cell.update(n=1,change=int(change),gained=int(change and q==5),
                introduced=int(change and q!=5 and bool(mask & truth)),
                already_excluded=int(change and not (mask & truth)))
    return change


def collect(root):
    order.provenance(root)
    seals = s.forecasts()
    p141 = archived_141()
    book = read('score178')
    old = read('result141b')
    check(book['seal']==s.PIN and old['trace']==prev.PIN)
    counts, linkage, stats, exposure = Counter(), Counter(), Counter(), Counter()
    phases, frozen, compare, by_run, available = (defaultdict(Counter) for _ in range(5))
    matched = Counter()
    trial_out,trial_runs = defaultdict(Counter),defaultdict(Counter)
    for i,rec in enumerate(m.source(root)):
        raw = m.incoming(rec)
        evidence = {key:(src,flag) for key,src,flag in support.support(rec['events'])}
        check(len(evidence)==len(raw))
        tags,transfers = project(raw,evidence)
        linkage.update(transfers)
        check((tags,transfers)==project(raw,evidence,reverse=True))
        blind,_ = project(raw,{})
        reset,_ = project(raw,evidence,reset=True)
        check(blind==['other' if t=='flow' else t for t in tags])
        n,entries = seals['entries'][f'r08b/{i}']
        check(n==0)
        predictions = {}
        views = {}
        for mode in s.c.MODES:
            lost,predictions[mode] = frozen_178(entries,len(raw),i,mode)
            hidden = {raw[j][1][0] for j,miss in enumerate(lost) if miss}
            views[mode],_ = project(raw,evidence,hidden)
            check(all(v=='outside' or v==t for v,t in zip(views[mode],tags,strict=True)))
        # Open the independent scenario and client fields only on the scoring side.
        refs = s.reference(rec)
        marks = order.ordering(rec,stats=stats)
        matched_indices = {j for _,a,b in s.matching(refs,False) for j in (a,b)}
        matched['sides'] += len(matched_indices)
        base,long = p141[i]
        counts['runs'] += 1
        by_run[str(i)].update(requests=len(raw),selected=0)
        counts['requests'] += len(raw)
        for j,(tag,x,position,first,second) in enumerate(zip(tags,refs,marks,base,long,strict=True)):
            q = x[3]
            q146 = x[4] if position=='before' else q
            check(2*abs(raw[j][0]*UNIT-x[0])<=UNIT and raw[j][1][2:]==(x[8][:2],x[8][2]))
            group = 'q'+str(q)
            by_run[str(i)]['all/'+group] += 1
            if tag!='outside':
                counts['selected'] += 1
                counts['transfer_difference'] += int(reset[j]!=tag)
                counts['client_regular'] += int(x[2]=='legit')
                counts['selected_edges'] += int(x[5])
                counts['selected_matched'] += int(j in matched_indices)
                phases['ablation'][group] += 1
                phases[tag][group] += 1
                phases[tag+'/ordered']['q'+str(q146)] += 1
                by_run[str(i)]['selected'] += 1
                by_run[str(i)][tag+'/'+group] += 1
                if x[5]:
                    phases[tag+'/boundaries'][f'q{x[4]}_{group}/{position}'] += 1
                if j in matched_indices:
                    matched[tag+'/'+group] += 1
            phases['reset/'+reset[j]][group] += 1
            for name,value in (('base',first),('long',second)):
                quality(compare['141/'+name],value,q)
                if tag=='flow':
                    quality(compare['141/'+name+'/'+group],value,q)
            if first!=second:
                compare['141/changed'][tag+'/'+group] += 1
            for mode in s.c.MODES:
                current = views[mode][j]
                if tag=='flow':
                    exposure[mode+'/kept' if current==tag else mode+'/hidden'] += 1
                for name,answers in predictions[mode].items():
                    mask = answers[j]
                    key = mode+'/'+name
                    quality(frozen[key],mask,q)
                    if tag!='outside':
                        quality(frozen[key+'/'+tag+'/'+group],mask,q)
                    if current=='flow':
                        quality(available[key+'/'+group],mask,q)
                        quality(available[key+'/ordered/q'+str(q146)],mask,q146)
                        if trial(trial_out[key+'/primary'],mask,q):
                            trial_runs[key][str(i)] += 1
                        trial(trial_out[key+'/ordered'],mask,q146)
    check(counts['requests']==6088 and counts['runs']==12 and matched['sides']==656)
    check(stats['changes']==108 and stats['outside']==8)
    for name in ('base','long'):
        row = compare['141/'+name]
        oldrow = old['groups']['clean/'+name+'/all']
        check(all(row[k]==oldrow[k] for k in ('n','right','excluded','ambiguous')))
    for mode in s.c.MODES:
        for name in ('repeat','active'):
            key = mode+'/'+name
            row = frozen[key]
            earlier = book['scores']['r08b/'+key]['all']
            check(row['n']==earlier['total'] and row['right']==earlier['right']
                  and row['excluded']==earlier['excluded'])
    return dict(source=m.PUBLIC_SHA, forecasts178=s.PIN, forecasts141=prev.PIN,
                counts=counts,linkage=linkage,phases=phases,matched=matched,
                by_run=by_run,previous=compare,full_selection=frozen,
                exposure=exposure,visible_selection=available,trial=trial_out,
                changed_per_run=trial_runs,delivery_ns=None,
                field_validation=None)


if __name__=='__main__':
    save('flow179',collect(Path(sys.argv[1])),sys.argv[2:])
