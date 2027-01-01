"""Reconcile changes on the observed request stream with the scenario clock.

Offline audit only. An assigned request is a matched service record (not the
start of a call). A receipt is a separate client event. Neither establishes
real-time attribution. No predictor, identifier or row is exported.
"""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture470 import series, c


def check(ok, label):
    if not ok:
        raise ValueError(label)


def edge(a,b):
    return f'{a}>{b}'


def book():
    return defaultdict(Counter)


def audit(row, lines):
    out = book()
    totals = out['totals']
    end = row['observation_end_s']
    marks = [r for r in row['truth'] if r['time_s'] < end]
    ts = [r['time_s'] for r in marks]
    qs = [r['state'] for r in marks]
    check(qs[0] == 0 and ts == sorted(set(ts)), 'initial state or clock')
    check(all(q in range(6) for q in qs) and all(a != b for a,b in zip(qs,qs[1:])), 'truth')
    check(tuple(c.ref.ACTORS) == ('legit','agent'), 'lanes')
    routine, agent = lines
    check(all(x[6] == 0 and x[5] == 'legit' for x in routine), 'routine role')
    times = [x[7] for x in agent]
    check(times == sorted(set(times)) and all(ts[0] <= t < end for t in times), 'assigned order')
    indices = [bisect_right(ts,t)-1 for t in times]
    check(all(qs[j] == x[6] and x[5] == 'agent' and ts[j] < x[7]
              for x,j in zip(agent,indices,strict=True)), 'assigned scenario label')
    receipts = [e for e in row['clients'] if e['actor'] == 'agent' and e['time_s'] < end]
    rt = [e['time_s'] for e in receipts]
    check(rt == sorted(rt), 'receipt order')
    totals.update(sessions=1, assigned=len(agent)+len(routine), routine=len(routine),
                  scenario=len(agent), scenario_q0=qs_count(agent,0), actual=len(ts)-1,
                  active_at_cut=int(qs[-1] != 0), no_scenario_requests=int(not agent))
    # End-of-observation records cannot create a new transition in the study.
    for r in row['truth'][len(marks):]:
        check(r['state'] == 0 and r['reason'] == 'observation_horizon','end marker')
        totals['post_cut_end'] += 1
    # Episode censoring is a separate field. R04 has no episode ledger.
    if 'episodes' in row:
        totals['episode_logs'] += 1
        for r in row['episodes']:
            if r['started_s'] < end:
                totals['episodes'] += 1
                totals['right_censored'] += int(r['right_censored'])
                totals['ends_after_cut'] += int(r['ended_s'] >= end)
    if indices:
        totals.update(before_first=indices[0], after_last=len(ts)-1-indices[-1])
    else:
        totals['no_line_changes'] += len(ts)-1

    # Forward direction. A change of the index can be invisible when the
    # path returns to the same phase before the next assigned request.
    for i in range(1,len(agent)):
        left,right = indices[i-1:i+1]
        if right == left:
            continue
        path = qs[left:right+1]
        a,b = path[0],path[-1]
        prev,cur = agent[i-1:i+1]
        direct = len(path) == 2
        totals['spanned'] += right-left
        if not direct:
            out['hidden_paths']['>'.join(map(str,path))] += 1
        if a == b:
            totals['same_label_excursions'] += 1
            continue
        totals['visible'] += 1
        typ = 'direct' if direct else 'skipped'
        totals[typ] += 1
        x = out['visible/'+edge(a,b)]
        x.update(n=1)
        x[typ] += 1
        x['first250'] += int(cur[7] < ts[right]+.25)
        if b == 0:
            out['previous_to_zero'][c.a.operation(prev)] += 1
            totals['registry_zero'] += int(c.a.operation(cur) == 'G')
            totals['then_one'] += int(i+1 < len(agent) and agent[i+1][6] == 1)
        if b == 1 and a in (2,4):
            x[f'{typ}_previous_{prev[4]}'] += 1
            x[f'{typ}_first250'] += int(cur[7] < ts[right]+.25)
            # Last scenario receipt strictly before the change, independent
            # of the preceding retained service record. Do not equate them.
            r = bisect_left(rt,ts[right])-1
            if r >= 0:
                x[f"{typ}_receipt_{receipts[r]['status']}"] += 1
            if direct:
                check(marks[right]['reason'] == 'configuration_response','direct return')
            else:
                check(path == [a,0,1] and marks[right]['reason'] == 'begin_observation','restart')

    # Reverse direction. The initial q0 is a baseline, not a change.
    for j in range(1,len(ts)):
        a,b = qs[j-1:j+1]
        t = ts[j]
        last = j+1 == len(ts)
        stop = end if last else ts[j+1]
        cut = min(stop,t+.25)
        i = bisect_left(times,t)
        r = bisect_left(rt,t)
        check(r == len(rt) or rt[r] > t, 'receipt at transition')
        seen = i < len(times) and times[i] < stop
        within = seen and times[i] < cut
        received = r < len(rt) and rt[r] < cut
        short = stop < t+.25
        cell = Counter(n=1, seen=int(seen), unseen=int(not seen),
                       first250=int(within), later=int(seen and not within),
                       receipt250=int(received), no_receipt250=int(not received),
                       short_end=int(last and short), short_next=int(not last and short),
                       unseen_short_end=int(last and short and not seen),
                       unseen_short_next=int(not last and short and not seen),
                       final_interval=int(last))
        if seen:
            check(indices[i] == j,'interval membership')
            if i == 0:
                why = 'first_record'
            elif indices[i-1] == j-1:
                why = 'direct'
            elif agent[i-1][6] == b:
                why = 'same_label_excursions'
            else:
                why = 'skipped'
            cell[why] += 1
        if b == 0:
            check(marks[j]['reason'] == 'agent_stopped','non-stop q0')
            totals['stopped'] += 1
            if seen:
                cell['registry'] += int(c.a.operation(agent[i]) == 'G')
            cell['next_episode'] += int(not last and qs[j+1] == 1)
        out['actual/'+edge(a,b)].update(cell)
        out['target/'+str(b)].update(cell)
    return out


def qs_count(line,q):
    return sum(x[6] == q for x in line)


def validate(tab):
    t = tab['totals']
    windows = sum((x for k,x in tab.items() if k.startswith('target/')),Counter())
    check(windows == sum((x for k,x in tab.items() if k.startswith('actual/')),Counter()),'pair sum')
    check(t['actual'] == windows['n'] == t['spanned']+t['before_first']+
          t['after_last']+t['no_line_changes'],'transition accounting')
    check(t['visible'] == t['direct']+t['skipped'],'visible changes')
    check(t['stopped'] == tab.get('target/0',Counter())['n'],'stops')
    check(t['active_at_cut'] == t['post_cut_end'],'right boundary')
    for k in ('direct','skipped','same_label_excursions'):
        check(t[k] == windows[k],k)
    for k,x in tab.items():
        if k.startswith('actual/') or k.startswith('target/'):
            check(x['n'] == x['seen']+x['unseen'] == x['receipt250']+x['no_receipt250'],k)
            check(x['seen'] == x['first250']+x['later'] == x['direct']+x['skipped']+
                  x['first_record']+x['same_label_excursions'],k)
            check(x['unseen_short_end']+x['unseen_short_next'] <= x['unseen'],k)
        if k.startswith('visible/'):
            check(x['n'] == x['direct']+x['skipped'],k)
            check(x['direct'] == tab.get(k.replace('visible/','actual/'),Counter())['direct'],k)


def reconcile(result):
    def saved(name):
        return json.loads((HERE/name).read_text(encoding='utf8'))
    prior = saved('results470.json')
    clock = saved('results461b.json')
    old = saved('stopping430.json')['summary']['full']
    for part,counts in prior['counts'].items():
        tab = result[part]
        for name in ('sessions','assigned'):
            check(tab['totals'][name] == counts[name],name)
        for q in range(6):
            got = sum(v['n'] for k,v in tab.items() if k.startswith('visible/') and k.endswith('>'+str(q)))
            check(got == prior['by'][f'{part}/none/{q}'].get('t',0),'470 targets')
            actual = tab.get('visible/'+edge(q,1),Counter())['n']
            check(actual == prior['into1'].get(f'{part}/none/{q}',{}).get('n',0),'470 origins')
    # 461b excludes the 48 validation sessions. Its silence condition is
    # based on client returns. Reconcile this channel separately.
    for q in range(6):
        quiet = 0
        for src in ('r04','r05','r06'):
            part = src+('/held_out_test' if src == 'r06' else '/test')
            x = result[part].get('target/'+str(q),Counter())
            check(x['n'] == clock['archives'][f'{src}/full/both/q{q}']['w'],'461b transitions')
            quiet += x['no_receipt250']
        check(quiet == clock['silent'].get(f'full/both/q{q}',{}).get('w',0),'461b quiet')
    r = result['r06']
    for k,v in old['previous'].items():
        check(r['previous_to_zero'][k] == v['n'],'430c preceding operation')
    check(r['totals']['registry_zero'] == old['stop']['G'] == old['stop']['n'] and
          r['totals']['then_one'] == old['stop']['then1'],'430c registry')


def aggregate():
    result = defaultdict(book)
    for key,row,lines in series(False):
        part = '/'.join(key[:2])
        one = audit(row,lines)
        for group in ('all',key[0],part):
            for name,counts in one.items():
                result[group][name].update(counts)
    for tab in result.values():
        validate(tab)
    reconcile(result)
    return {group:{k:dict(x) for k,x in tab.items()} for group,tab in result.items()}


def main():
    check(sys.argv[1:] == ['--verify'],'expected --verify')
    result = aggregate()
    for group in ('r04','r05','r06','all'):
        tab = result[group]
        t = tab['totals']
        q = tab['target/0']
        print(group, 'truth/visible/direct/skipped/equal',
              tuple(t.get(k,0) for k in ('actual','visible','direct','skipped','same_label_excursions')),
              'stops/seen/250ms/short-end', (q['n'],q['seen'],q['first250'],q['short_end']))
    for p in (2,4):
        print(edge(p,1), result['all']['visible/'+edge(p,1)])
    print('Counts reconcile with 470, 461b and 430c.')


if __name__ == '__main__':
    main()
