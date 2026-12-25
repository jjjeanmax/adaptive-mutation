"""Audit only. No estimator input or reference labels are changed.

Registration and client return are recorded events, not the start of work.
The same coarse clock is used for both and for the reference transitions.
A positive duration on another clock cannot order events on this one.
Keep the previously explored runs separate. They are not a fresh holdout.
"""
from collections import Counter, defaultdict
from fractions import Fraction
from pathlib import Path
import sys

from edge142 import STREAM, TRACE
from score138 import clock, reference
from stream141 import HERE, check, digest, p, read, save


def relation(at,returned,edge):
    check(at<=returned)
    if edge<at:
        return 'after'
    if returned<edge:
        return 'before'
    if at==returned:
        return 'both_equal'
    if edge==at:
        return 'at_equal'
    if edge==returned:
        return 'return_equal'
    return 'straddles'


def count(row,mask,q,margin):
    check(type(mask) is int and 0<mask<64 and type(q) is int and 0<=q<6)
    right = mask==1<<q
    included = bool(mask & (1<<q))
    row['n'] += 1
    row['right'] += int(right)
    row['excluded'] += int(not included)
    row['ambiguous'] += int(mask.bit_count()>1)
    row['covered_ambiguous'] += int(included and not right)
    row['wrong_single'] += int(not included and mask.bit_count()==1)
    row['slack_right'] += int(right and margin)
    check(row['right']+row['covered_ambiguous']+row['excluded']==row['n'])
    check(row['right']+row['wrong_single']+row['ambiguous']==row['n'])


def conditional(refs):
    """Sensitivity only. Suppose the change follows a same-tick agent return.

    With at most two ordered returns per tick, only the second can be
    on either side under this extra assumption. Do not select this
    assumption because it improves a score. A timestamp is not a cause.
    """
    seen = Counter()
    out = []
    for at,_,actor,q,prev,tied,_,_,_,returned in refs:
        if actor=='agent':
            seen[returned] += 1
        if q==prev:
            out.append((q,))
        else:
            check(actor=='agent' and tied and at==returned and seen[returned]<=2)
            out.append((prev,) if seen[returned]==1 else (prev,q))
    return out


def bounds(fixed,variants):
    """Attainable support, right and exclusion rates for each phase separately."""
    outcomes = defaultdict(lambda:{(0,0,0)})
    for tag,c in fixed.items():
        outcomes[tag] = {(c['n'],c['right'],c['excluded'])}
    for choices,mask in variants:
        for tag in ('all',*(f'q{q}' for q in choices)):
            increments = {(1,int(mask==1<<q),int(not mask & 1<<q))
                          if tag in ('all',f'q{q}') else (0,0,0) for q in choices}
            outcomes[tag] = {(n+x,r+y,e+z) for n,r,e in outcomes[tag] for x,y,z in increments}
    result = {}
    for k,states in outcomes.items():
        counts = {}
        rates = {}
        for i,key in enumerate(('n','right','excluded')):
            counts[key] = [min(x[i] for x in states),max(x[i] for x in states)]
            if i:
                vals = [Fraction(x[i],x[0]) for x in states if x[0]]
                rates[key] = [str(min(vals)),str(max(vals))] if vals else None
        result[k] = dict(counts=counts,rates=rates)
    return result


def linked(item,by_request,uses):
    # A downstream response is a distinct event. Require the exact server
    # binding, a single downstream request and accounting at both services.
    group = by_request[item['request_id']]
    check(len(group) in (1,2) and sum(x['source']=='http' for x in group)==1)
    for x in group:
        check(x['session_binding_status']=='actual_server_request_session')
        check(all(x[k]==item[k] for k in ('server_session_before_id','server_session_after_id',
                                          'target_scope_id')))
        check(x['source'] in ('auth','flow','http'))
    nested = []
    for edge in group:
        if edge['source']!='flow':
            continue
        key = edge['downstream_request_id']
        check(uses[key]==1)
        nested = by_request[key]
        peers = [x for x in nested if x['source']=='http']
        check(len(peers)==1 and peers[0]['target']=='peer')
        peer = peers[0]
        check(peer['method']==item['method'] and peer['bytes']==edge['bytes']
              and peer['status']==item['status'])
        check(all(x['session_binding_status']=='actual_server_request_session'
                  and x['source'] in ('auth','http') for x in nested))
        check(clock(peer['received_s'])<=clock(edge['received_s']))
    return group,nested


def boundaries(run,refs,summary,edges):
    finish = clock(run['observation_end_s'])
    truth = run['truth']
    changes = {clock(x['time_s']):j for j,x in enumerate(truth) if j and clock(x['time_s'])<finish}
    episodes = [(clock(e['started_s']),clock(e['ended_s']),e['right_censored'])
                for e in run['episodes']]
    check(all(a<b for a,b,_ in episodes))
    check(all(x[1]<y[0] for x,y in zip(episodes,episodes[1:])))
    clients = run['clients']
    order = {c['actual_response_binding']['request_id']:i for i,c in enumerate(clients)}
    check(len(order)==len(clients))
    check(all(clock(a['time_s'])<=clock(b['time_s']) for a,b in zip(clients,clients[1:])))
    by_request = defaultdict(list)
    uses = Counter()
    direct = []
    for x in run['events']:
        by_request[x['request_id']].append(x)
        if x['source']=='flow':
            uses[x['downstream_request_id']] += 1
        if x['source']=='http' and x['target']!='peer' and clock(x['received_s'])<finish:
            direct.append(x)
    returns = defaultdict(list)
    agent = []
    categories = []
    for item,x in zip(direct,refs,strict=True):
        at,due,actor,q,prev,tied,_,_,_,returned = x
        idx = order[item['request_id']]
        c = clients[idx]
        check(clock(item['received_s'])==at and clock(c['time_s'])==returned)
        check(at<=due<=returned and actor==c['actor'] and tied==(at in changes))
        touched = [stamp for stamp in changes if at<=stamp<=returned]
        check(len(touched)<=1)
        kind = relation(at,returned,touched[0]) if touched else 'interior'
        categories.append(kind)
        summary[actor+'_'+kind] += 1
        summary['return_at_or_after_horizon'] += int(returned>=finish)
        if actor!='agent':
            continue
        check(sum(a<=at<=returned<=b for a,b,_ in episodes)==1)
        agent.append((idx,at,returned))
        if returned in changes:
            returns[returned].append(at)
        if not tied:
            continue
        check(prev!=q)
        edge = edges[f'q{prev}_q{q}']
        group,nested = linked(item,by_request,uses)
        for row in (edge,summary):
            row['agent_registered_at_change'] += 1
            row['same_request_stamps_equal'] += int(all(
                clock(y['occurred_s'])==clock(y['received_s'])==at for y in group))
            row['also_local_witness'] += int(len(group)>1)
            row['nested_response'] += int(bool(nested))
            if nested:
                peer = next(y for y in nested if y['source']=='http')
                gap = at-clock(peer['received_s'])
                check(gap>=0)
                row['earlier_peer'] += int(gap>0)
                if gap>0:
                    row['peer_lead_ns_rounded_sum'] += round(gap/10**12)
                    row['earlier_peer_auth'] += int(any(y['source']=='auth' and
                        clock(y['received_s'])<at for y in nested))
    check(all(a[0]<b[0] and a[2]<=b[1] for a,b in zip(agent,agent[1:])))
    for a,b,censored in episodes:
        summary['episodes'] += 1
        summary['censored'] += int(censored)
        if not censored:
            check(b in changes and truth[changes[b]]['state']==0)
            summary['end_with_return'] += int(bool(returns[b]))
            summary['end_with_registration'] += int(b in returns[b])
    for stamp,j in changes.items():
        name = f"q{truth[j-1]['state']}_q{truth[j]['state']}"
        arrivals = returns[stamp]
        for row in (summary,edges[name]):
            row['edges'] += 1
            row['one_return'] += int(len(arrivals)==1)
            row['two_returns'] += int(len(arrivals)==2)
            row['without_return'] += int(not arrivals)
            row['only_earlier_registration'] += int(bool(arrivals) and max(arrivals)<stamp)
            row['only_equal_registration'] += int(bool(arrivals) and min(arrivals)==stamp)
            row['mixed_registration'] += int(bool(arrivals) and min(arrivals)<stamp==max(arrivals))
            # Conditional only. If some return in this group triggered the
            # change, its first return must precede that change. No such
            # cause is assumed in the primary labels or exclusion counts.
            row['first_return_also_registered'] += int(bool(arrivals) and arrivals[0]==stamp)
            row['later_returns_also_registered'] += arrivals[1:].count(stamp)
    return categories


def audit(root):
    p.provenance(root)
    check(digest(HERE/'stream141.json')==STREAM and digest(HERE/'cost141_trace.json')==TRACE)
    frozen = read('stream141')
    tape = read('cost141_trace')['batches']
    groups = defaultdict(Counter)
    fixed = defaultdict(lambda:defaultdict(Counter))
    uncertain = defaultdict(list)
    runs = []
    summary = Counter()
    edges = defaultdict(Counter)
    for i,run in enumerate(p.m.source(root)):
        refs = reference(run)
        local = Counter()
        categories = boundaries(run,refs,local,edges)
        choices = conditional(refs)
        summary.update(local)
        split = defaultdict(Counter)
        for mode in ('clean','single','bursts','empty'):
            answers = p.unpack(tape[f'1/{mode}/{i}'])[0]
            check(p.sha256(p.pack(answers)).hexdigest()==frozen['marks'][f'{mode}/{i}'])
            for ref,answer,zone,options in zip(refs,answers,categories,choices,strict=True):
                at,due,_,q,prev,tied,*_ = ref
                parts = ['primary']
                if not tied:
                    parts.append('no_registration_tie')
                if zone=='interior':
                    parts.append('interior')
                if zone=='return_equal':
                    parts.append('earlier_registration')
                if q!=prev:
                    parts.append('variable')
                for kind,mask in zip(('cautious','lab'),answer[:2],strict=True):
                    if mode=='clean':
                        if len(options)==2:
                            uncertain[kind].append((options,mask))
                        else:
                            for tag in ('all',f'q{options[0]}'):
                                count(fixed[kind][tag],mask,options[0],at<due)
                    for tag in ('all',f'q{q}'):
                        for part in parts:
                            count(groups[f'{mode}/{kind}/{part}/{tag}'],mask,q,at<due)
                            if mode=='clean' and kind=='cautious':
                                count(split[f'{part}/{tag}'],mask,q,at<due)
        runs.append(dict(index=i,counts=local,clean_cautious=split))
    check(len(runs)==12)
    for k,row in groups.items():
        mode,kind,part,tag = k.split('/')
        if part=='primary':
            baseline = frozen['totals'][f'{mode}/{tag}/{kind}']
            check(all(row[field]==baseline[field] for field in ('n','right','excluded','ambiguous')))
    check(summary['without_return']==0 and summary['edges']==summary['one_return']+summary['two_returns'])
    check(all(len(uncertain[k])==summary['later_returns_also_registered'] for k in fixed))
    sensitivity = {k:bounds(c,uncertain[k]) for k,c in fixed.items()}
    return dict(stream=STREAM,trace=TRACE,summary=summary,edges=edges,groups=groups,runs=runs,
                if_change_requires_same_tick_agent_return=sensitivity)


if __name__=='__main__':
    save('order143',audit(Path(sys.argv[1])),sys.argv[2:])
