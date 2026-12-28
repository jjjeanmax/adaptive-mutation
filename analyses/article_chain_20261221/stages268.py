"""Reconcile passive worker checkpoints. No new clocks, labels or forecasts.

The sender's return time is not a boundary on the receiver's actual read.
Do not charge a post-completion audit read as an in-work read.
"""
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
import sys

import score266c as base
from score266c import check, reference, a, HERE, MODES, run


DEST = HERE / 'stages268.json'
STEPS = ('arrive', 'issue', 'both', 'returned', 'read', 'use', 'done')


def boundary(attempt, new):
    """Offset of the *last* probe. Prior attempts, if any, missed."""
    check(attempt >= 1)
    if attempt == 1:
        return 0
    if new and attempt == 2:
        return 128
    return (attempt - 1 - int(new)) * 512


def phases(row, prior, q, new, singleton):
    c1,c2,l,r,_,arrival,probe,ready,issue,apply,end,sent,got,use,done,back, \
        tries,spent,words,mask,_,chosen,hit = row
    local = min(c1,c2,l,r,ready,run.LIMIT)
    cut = min(local, prior)
    truth = 1 << q
    correct = mask == truth
    index = boundary(tries,new)
    check(index < words * 4 and 0 <= spent <= ready-arrival)
    check(arrival <= probe <= use <= done <= ready <= back)
    check(issue <= sent <= apply <= end <= back if new
          else issue <= apply <= end <= sent <= back)
    check((probe <= got <= use and issue <= got) if hit
          else (got >= ready and chosen == 63))
    result = Counter(n=1, correct=int(correct), excluded=int(not truth & mask),
                     used_excluded=int(not truth & chosen), missed=int(not hit),
                     missed_first=int(not hit or tries > 1),
                     missed_second=int(tries > 2 or (not hit and tries == 2)))
    timing = dict(arrival=arrival, issue=issue, active=ready-arrival,
                  issue_to_return=sent-issue, limit=cut, issue_minus_limit=issue-cut,
                  arrival_minus_limit=arrival-cut, probe_cost=spent)
    if not correct:
        return result,timing
    both = max(arrival, issue) < cut
    returned = max(arrival, sent) < cut
    read = bool(hit and issue < got < cut)
    used = read and use < cut
    recorded = used and chosen == truth and arrival < done < cut
    check(not recorded or read)
    check(not (read or returned) or both)
    result.update(arrive=int(arrival < cut), issue=int(issue < cut), both=int(both),
                  returned=int(returned), read=int(read), use=int(used), done=int(recorded),
                  first_hit=int(hit and tries == 1), second_hit=int(hit and tries == 2),
                  first_done=int(recorded and tries == 1), second_done=int(recorded and tries == 2),
                  later_done=int(recorded and tries > 2), late_audit=int(not hit),
                  issue_tie=int(issue == cut), arrival_tie=int(arrival == cut),
                  received_tie=int(hit and got == issue),
                  read_before_return=int(hit and got < sent),
                  read_without_return=int(read and not returned),
                  done_without_return=int(recorded and not returned),
                  after_read_before_use=int(read and not used),
                  after_use_before_done=int(used and not recorded))
    if hit:
        timing.update(issue_to_read=got-issue, return_to_read=got-sent,
                      last_probe_to_read=got-probe, arrival_to_probe=probe-arrival,
                      read_to_use=use-got, read_to_done=done-got, use_to_done=done-use)
    if not both:
        result.update(early_loss=1, only_issue_late=int(arrival < cut),
                      only_work_late=int(issue < cut),
                      both_late=int(min(arrival,issue) >= cut),
                      only_prior_limit=int(max(issue,arrival) < local),
                      early_single=int(singleton))
        timing.update(late_before_read=max(arrival,issue)-cut)
        if issue >= cut:
            timing['issue_over'] = issue-cut
        if arrival >= cut:
            timing['arrival_over'] = arrival-cut
    elif not read:
        result.update(read_loss=1, sender_returned=int(returned),
                      final_probe_late=int(probe >= cut), first_loss=int(tries == 1),
                      second_loss=int(tries == 2), later_loss=int(tries > 2),
                      second_hit_late=int(hit and tries == 2),
                      second_after_return=int(hit and tries == 2 and returned and probe >= cut),
                      at_512_after_return=int(hit and index == 512 and returned and probe >= cut))
        timing.update(slack_before_read=cut-max(arrival,issue))
        if hit:
            timing['loss_issue_to_read'] = got-issue
            timing['loss_return_to_read'] = got-sent
    elif not used:
        timing['loss_read_to_use'] = use-got
    return result,timing


def summarize(v):
    s = sorted(v)
    return dict(n=len(s), median=median(s), p95=s[(95*len(s)-1)//100], maximum=s[-1])


def cell(counts, needed):
    for metric in ('read_loss', 'early_loss', 'only_issue_late', 'only_work_late',
                   'both_late', 'only_prior_limit', 'early_single', 'sender_returned',
                   'final_probe_late', 'first_loss', 'second_loss', 'later_loss',
                   'second_hit_late', 'second_after_return', 'at_512_after_return'):
        counts.setdefault(metric, 0)
    check(counts['n'] >= counts['correct'] >= counts['both'] >= counts['read']
          >= counts['use'] >= counts['done'])
    check(counts['early_loss'] == counts['only_issue_late'] + counts['only_work_late']
          + counts['both_late'] == counts['correct']-counts['both'])
    check(counts['read_loss'] == counts['first_loss'] + counts['second_loss']
          + counts['later_loss'] == counts['both']-counts['read'])
    check(counts['first_done']+counts['second_done']+counts['later_done']==counts['done'])
    counts['required'] = needed
    for k in STEPS:
        counts[k+'_deficit'] = max(0, needed-counts[k])
        counts[k+'_below'] = int(counts[k] < needed or
                                 20*max(counts['excluded'],counts['used_excluded']) > counts['n'])


def report(root, module=base, new=False):
    saved = module.read()
    stream = iter(module.batches())
    counts = defaultdict(Counter)
    passed = defaultdict(Counter)
    details = defaultdict(list)
    durations = defaultdict(lambda:defaultdict(list))
    usage = defaultdict(Counter)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        ties = Counter(r[0] for r in refs)
        full = {r[3] for r in refs} == set(range(6))
        for mode in MODES:
            for size in module.trial.SIZES:
                ii,m,k,rows,_,earlier = next(stream)
                check((ii,m,k)==(i,mode,size))
                if not full:
                    continue
                key = f'{m}/{k}'
                cells = [Counter() for _ in range(6)]
                critical = [defaultdict(list) for _ in range(6)]
                for x,p,v in zip(rows,earlier,refs,strict=True):
                    q = v[3]
                    c,t = phases(x,p,q,new,ties[v[0]] == 1)
                    cells[q].update(c)
                    if c['correct']:
                        for name,value in t.items():
                            durations[key][name].append(value)
                            if name in ('issue_over','arrival_over','late_before_read'):
                                critical[q][name].append(value)
                cpu,wall = saved['usage'][f'{i}/{key}'][2]
                check(cpu >= 0 and wall > 0)
                usage[key].update(cpu_ns=cpu,wall_ns=wall)
                for q,c in enumerate(cells):
                    cell(c, (4*c['n']+4)//5)
                    counts[key].update(c)
                    # Preserve the two original borderline groups even if resolved.
                    if c['both_below'] or (m=='clean' and size==4096 and (i,q) in ((4,5),(5,3))):
                        details[key].append(dict(run=i,phase=q,counts=c,
                            critical_ns={n:summarize(z) for n,z in critical[q].items()},
                            run_cpu_ns=cpu,run_wall_ns=wall))
                for step in STEPS:
                    passed[key][step] += int(all(not c[step+'_below'] for c in cells))
    check(next(stream,None) is None and len(counts) == 4)
    for key,c in counts.items():
        check((c['n'],c['required']) == (2311,1857))
    return dict(seal=module.LOCK, totals=counts, passed=passed, details=details,
                active_worker=usage,
                correct_ns={k:{n:summarize(v) for n,v in d.items()} for k,d in durations.items()})


def compare(root):
    import score268a as current
    old, new = report(root), report(root,current,True)
    delta = {}
    for key,c in old['totals'].items():
        d = new['totals'][key]
        check((c['correct'],c['excluded']) == (d['correct'],d['excluded']))
        delta[key] = {k:d[k]-c[k] for k in (*STEPS,'read_loss','early_loss',
                                           'done_deficit','read_deficit')}
    return dict(previous=old,current=new,delta=delta,method=a.c.digest(Path(__file__)),
                retrospective=True,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(base.t.verify_or_write(DEST,compare(Path(sys.argv[1])),len(sys.argv)==3))
