"""Reconstruct forecasts and outcomes independently, after sealing observations."""
from collections import Counter, defaultdict
from itertools import permutations

NAMES = ('debt','local','bound','grant','receipt','owner','simple','joined')
LIMIT = 250_000_000


def check(ok):
    if not ok:
        raise ValueError('inconsistent dispatch record')


def reconstruct(event):
    need, generation, grant, receipt = event
    version, old, own, other, complete = need
    check(complete and len(old)==2)
    remaining = {i for i in range(2) if old[i] < version}
    def applicable(pair):
        return {i for i in remaining if pair and pair[0]==version and pair[1] & (1<<i)}
    work = applicable(own)
    possibilities = set()
    for order in permutations((0,1)):
        vacant = remaining.copy()
        for w in order:
            todo = applicable((own,other)[w])
            if w == 0:
                possibilities.add(bool(todo & vacant))
            vacant.difference_update(todo)
    bound = possibilities.pop() if len(possibilities)==1 else None
    def fresh(msg):
        return None if not msg or msg[0]!=generation else {
            i for i in range(2) if msg[1] & (1<<i)}
    def joined(chosen):
        return None if chosen is None else bool(work & chosen)
    a,b = fresh(grant),fresh(receipt)
    check(a is None or b is None or a==b)
    owner = b if b is not None else a
    has = None if owner is None else bool(owner)
    return (bool(remaining),bool(work),bound,joined(a),joined(b),has,
            None if has is None else bool(has and work),joined(owner))


def truth(jobs, output):
    values = jobs[0]['values']
    check(len(values)==2 and values==jobs[1]['values'])
    check(output['started']==[(w,*job['receipt']) for w,job in enumerate(jobs)])
    applied, secondary, cells = set(),set(),set()
    for record in output['log']:
        cell,rev,data,writer = record
        check(cell not in cells and values[cell]==(cell,rev,data))
        cells.add(cell)
        check(output['replica'][cell]==record)
        if writer is not None:
            check(writer in (0,1))
            applied.add(writer)
    check(applied=={w for *_,w in output['replica'] if w is not None})
    for w, total in output['second']:
        check(total==sum(row[2] for row in jobs[w]['values']) and w not in secondary)
        secondary.add(w)
    return tuple((w in applied,w in secondary) for w in (0,1))


def score(rows, cases):
    counts = defaultdict(Counter)
    within = defaultdict(lambda:defaultdict(Counter))
    snapshots = defaultdict(dict)
    times = defaultdict(Counter)
    orders = Counter()
    for block,case,primary,order,apply,arms in rows:
        live,output = arms['live']
        ref,control = arms['control']
        check(output==control and case not in snapshots[block])
        labels = truth(live,output)
        check(labels==truth(ref,control))
        events = []
        if case=='base':
            orders[f'issue{order.index(primary)}_apply{apply.index(primary)}'] += 1
        for w,(job,base) in enumerate(zip(live,ref,strict=True)):
            for entry in (job,base):
                check(entry['issued']<=entry['entered']<=entry['stamp']<=entry['opening']
                      <=entry['read']<=entry['end'])
            event = job['event']
            check(event==base['event'] and job['values']==base['values'] and base['answer']==[])
            check(event.revision==job['receipt'][0])
            check(event.receipt is None or event.receipt==job['receipt'])
            check(event.grant is None or event.grant[0]<event.revision or event.grant==job['receipt'])
            ((guesses,observed,sent,received),) = job['answer']
            check(job['stamp']<=observed<=sent<=received)
            expected = reconstruct(event)
            check(len(guesses)==len(expected) and all(x is y for x,y in zip(guesses,expected)))
            events.append((event,guesses))
            used,secondary = labels[w]
            started = received-job['entered']
            issued = received-job['issued']
            budget = issued<LIMIT
            early = received<job['opening']
            timely = early and budget
            control_start = started < base['opening']-base['entered']
            control_issue = issued < base['opening']-base['issued']
            strict = timely and control_start and control_issue
            secondary_timely = budget and received<job['read']
            secondary_strict = (secondary_timely and started < base['read']-base['entered']
                                and issued < base['read']-base['issued'])
            check(not strict or secondary_strict)
            time = dict(n=1,issued_ns=issued,started_ns=started,
                        own_opening_ns=job['opening']-job['entered'],
                        control_opening_ns=base['opening']-base['entered'],
                        own_issue_opening_ns=job['opening']-job['issued'],
                        control_issue_opening_ns=base['opening']-base['issued'],
                        own_read_ns=job['read']-job['entered'],
                        control_read_ns=base['read']-base['entered'],
                        control_issue_ns=base['read']-base['issued'],
                        own_issue_ns=job['read']-job['issued'],
                        before_opening=int(early),budget=int(budget),window=int(strict),
                        observed_before=int(observed<job['opening']),sent_before=int(sent<job['opening']),
                        before_read=int(received<job['read']),read_window=int(secondary_strict),
                        observed_before_read=int(observed<job['read']),sent_before_read=int(sent<job['read']),
                        control_start=int(control_start),control_issue=int(control_issue))
            times[block].update(time)
            for name,guess in zip(NAMES,guesses,strict=True):
                hit = guess is used
                wrong = guess is not None and not hit
                tally = dict(n=1,applied=int(used),dual=int(used and secondary),
                             correct=int(hit),error=int(wrong),unknown=int(guess is None),
                             fp=int(wrong and not used),fn=int(wrong and used),
                             before=int(early and hit),timely=int(timely and hit),
                             strict=int(strict and hit),strict_error=int(strict and wrong),
                             read_timely=int(secondary_timely and hit),
                             read_strict=int(secondary_strict and hit),
                             read_strict_error=int(secondary_strict and wrong),
                             read_gained=int(secondary_strict and not hit and guesses[-1] is used),
                             read_lost=int(secondary_strict and hit and guesses[-1] is not used),
                             gained=int(strict and not hit and guesses[-1] is used),
                             lost=int(strict and hit and guesses[-1] is not used))
                counts[name+'/all'].update(tally)
                counts[name+'/'+case].update(tally)
                within[block][name].update(tally)
        snapshots[block][case] = tuple(events),labels
    for group in snapshots.values():
        check(set(group)==set(cases) and group['base']==group['repeat'])
        sample,outcomes = group['base']
        for case in ('dual','late','late_cancel'):
            check(group[case][0]==sample)
        check(sum(x[1]!=y[1] for x,y in zip(outcomes,group['dual'][1]))==1)
        check(all(x[0]!=y[0] for x,y in zip(outcomes,group['late'][1])))
        check(all(not x[0] for x in group['late_cancel'][1]))
        for case in ('missing_grant','missing_receipt','outage'):
            check(group[case][1]==outcomes)
        for case in ('missing_grant','missing_receipt'):
            check(all(x[1][-1] is y[1][-1] for x,y in zip(sample,group[case][0])))
        check(group['early'][1]==group['stale'][1]==group['stale_only'][1])
        for case in ('outage','stale_only'):
            check(all(x[1][-1] is None for x in group[case][0]))
    if len(snapshots)==24:
        check(len(orders)==4 and set(orders.values())=={6})
    best = counts['joined/all']
    improved = {}
    for name in NAMES:
        row = counts[name+'/all']
        check(row['n']==2*len(rows)==row['correct']+row['unknown']+row['error'])
        check(row['gained']-row['lost']==best['strict']-row['strict'])
        check(row['read_gained']-row['read_lost']==best['read_strict']-row['read_strict'])
        improved[name] = best['strict']>row['strict'] and best['error']<=row['error']
    return dict(counts=counts, by_block=[dict(rules=within[i],time=times[i]) for i in sorted(within)],
                times={k:sum(t[k] for t in times.values()) for k in times[0]},
                orders=orders,improved=improved)
