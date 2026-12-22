"""Retrospective bounds, using only the pinned primary records and existing offline readers."""
from collections import Counter, defaultdict
from contextlib import closing
from decimal import Decimal
import gzip
import json
from pathlib import Path
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import verify_service as service
sys.path.insert(0, str(HERE.parent/'closed_loop'))
import audit_contrast as contrast
import audit_reservation as reservation
import verify

MS = 1_000_000
ACTIONS = ('a0', 'aE', 'aS')


def require(ok):
    if not ok:
        raise ValueError('incomplete or inconsistent service contrast')


def pair_blocks(rows):
    groups = defaultdict(dict)
    for r in rows:
        s = r['spec']
        k = s['cycle'], s['block']
        require(s['policy'] not in groups[k])
        groups[k][s['policy']] = r
    results = defaultdict(Counter)
    for group in groups.values():
        require(set(group) == {'keep','readmit','no_readmit'})
        keep, yes, no = (group[k] for k in ('keep','readmit','no_readmit'))
        for r in group.values():
            fields = ('cycle','block','mode','load','family','trajectory_step','target_action',
                      'limits','dependency','prescribed_delay_s','prefix_failure_target')
            require(all(r['spec'][f] == keep['spec'][f] for f in fields))
            require(r['limits'] == keep['limits'])
        require(keep['action'] == 'a0')
        c = results[keep['spec']['mode']]
        c['blocks'] += 1
        c['keep_errors'] += keep['errors']
        c['readmit_minus_one'] += yes['errors'] - no['errors'] == -1
        c['readmit_plus_one'] += yes['errors'] - no['errors'] == 1
        c['different_action'] += yes['action'] != no['action']
        for field in ('errors','ready','p95'):
            delta = yes[field] - no[field]
            c[field+'_lower'] += delta < 0
            c[field+'_higher'] += delta > 0
            c[field+'_equal'] += delta == 0
        for arm, row in (('readmit',yes), ('no_readmit',no)):
            c[arm+'_additional_errors'] += row['errors'] - keep['errors']
    return dict(results)


def full_service(z, cycle):
    # Existing validator checks measurements, source/channel agreement, limits and all forecasts.
    service.service(z, cycle)
    rows, counts = [], defaultdict(Counter)
    for i in range(72):
        path = f'data/cycle{cycle:02}/evaluation/episode-{i:03}.json.gz'
        r = json.loads(gzip.decompress(z.read(path)), parse_float=Decimal)
        x, _, ready = service.measured(r)
        action = r['action']
        require(action in ACTIONS and r['spec']['load']=='reference')
        # spec.action is a placeholder. Use the actual executed action.
        disturbed = r['disturbance']['applied_delay_s'] > 0
        row = counts[action]
        row['episodes'] += 1
        row['disturbed'] += disturbed
        row['errors'] += x[0]
        row['forecast_miss'] += any(r['forecast_exceedance_components'])
        row['limit_miss'] += any(r['quality_violation_components'])
        rows.append(dict(spec=r['spec'], limits=r['limits'], action=action,
                         errors=x[0], ready=ready, p95=x[1]))
    return dict(by_action=dict(counts), paired=pair_blocks(rows))


def compact(data, rows):
    """Measure the four actual background requests in each registered pilot episode."""
    items = defaultdict(dict)
    for msg in data['service']:
        if msg['kind'] not in ('prepare', 'step'):
            continue
        episode = items[msg['identity']['operation']]
        value = msg['answer']
        if msg['kind'] == 'prepare':
            require(not episode)
            episode[0] = value['latency']
        else:
            value = value.get('row', value)
            require(value['slot'] not in episode)
            episode[value['slot']] = value['work']
    out = []
    for r, ref in zip(rows, data['truth'][1:], strict=True):
        entry = items.pop(ref['identity']['operation'])
        require(set(entry) == set(range(5)))
        baseline = entry.pop(0)
        successful = [w['total'] for w in entry.values() if w['status']==200]
        require(successful and len(successful) + r['errors']==4 and max(successful)==r['peak'])
        require(baseline + 10*MS == r.get('latency_forecast',r.get('upper')))
        require(r['applied'] in ACTIONS and r['y'] in (0,1))
        out.append(dict(arm=ref['policy'], block=r['block'], case=r.get('case'), extra=r['extra'],
                        action=r['applied'], baseline=baseline, peak=r['peak'], errors=r['errors'],
                        completed=r['y'], refresh=r.get('reloads')))
    require(not items)
    return out


def archives():
    first = verify.read()
    second = contrast.load()
    third = reservation.load()
    uri = (reservation.OBS/'recipient.sqlite').as_uri()+'?mode=ro'
    with closing(sqlite3.connect(uri, uri=True)) as db:
        return [compact(first,verify.reconcile(first)),
                compact(second,verify.reconcile(second,contrast.c.select)),
                compact(third,reservation.reconcile(third,db))]


def margins(rows):
    """Tightest nonnegative additional bound with no in-sample exceedance."""
    def bound(subset):
        return max(0, max(r['peak'] - r['baseline'] for r in subset))
    return {'all': bound(rows), **{a: bound(r for r in rows if r['action']==a) for a in ACTIONS}}


def evaluate(rows, frozen):
    stats = defaultdict(Counter)
    tasks = defaultdict(Counter)
    misses = []
    for r in rows:
        act, t, b = r['action'], r['peak'], r['baseline']
        c = stats[act]
        c['episodes'] += 1
        c['errors'] += r['errors']
        c['error_bound_miss'] += r['errors'] > int(act!='a0')
        c['strict_sla_miss'] += r['errors'] > 0 or t > 100*MS
        c['one_error_sla_miss'] += r['errors'] > 1 or t > 100*MS
        c['peak_ns'] = max(c['peak_ns'], t)
        c['above_baseline'] += t > b
        c['above_fixed_10ms'] += t > 10*MS
        c['above_original'] += t > b+10*MS
        c['above_first_global'] += t > b+frozen['all']
        c['above_first_action'] += t > b+frozen[act]
        if not r['extra']:
            task = tasks[r['arm']]
            task['ordinary'] += 1
            task['incomplete'] += 1-r['completed']
            task['strict_ok'] += not r['errors'] and t <= 100*MS
            task['lost_despite_strict'] += not r['completed'] and not r['errors'] and t <= 100*MS
            task['lost_despite_one'] += not r['completed'] and r['errors'] <= 1 and t <= 100*MS
        if t > b+min(frozen[act],frozen['all']):
            misses.append(r)
    return dict(by_action=dict(stats), ordinary_by_policy=dict(tasks), transferred_misses=misses)


def compare_updates(rows):
    groups = defaultdict(dict)
    for r in rows:
        arm = r['arm']
        if arm in ('reactive','linked'):
            group = groups[r['case'],r['block'],r['extra']]
            require(arm not in group)
            group[arm] = r
    require(len(groups)==160)
    counts = defaultdict(Counter)
    for group in groups.values():
        require(set(group)=={'linked','reactive'})
        pre, post = group['linked'], group['reactive']
        require(pre['action']==post['action'])
        c = counts[pre['action']]
        c['pairs'] += 1
        c['same_task_outcome'] += pre['completed']==post['completed']
        c['same_refresh_count'] += pre['refresh']==post['refresh']
        c['pre_errors'] += pre['errors']
        c['post_errors'] += post['errors']
        c['pre_peak_higher'] += pre['peak'] > post['peak']
        c['pre_peak_lower'] += pre['peak'] < post['peak']
    return dict(counts)


def pilots():
    rows = archives()
    limits = margins(rows[0])
    return dict(first_margins_ns=limits, pilots=[evaluate(x,limits) for x in rows],
                paired_updates=compare_updates(rows[2]))


def report():
    with service.archive(service.PINS['article4']) as z:
        full = [full_service(z,c) for c in (1,2)]
    return dict(r08=full, **pilots())


if __name__ == '__main__':
    result = HERE/'result.json'
    if sys.argv[1:] == ['--pilots-only']:
        expected = json.loads(result.read_bytes())
        del expected['r08']
        require(pilots()==expected)
        print('Verified three pilot series and 160 update pairs. Four-component r08 check omitted.')
    elif sys.argv[1:] == ['--write']:
        data = report()
        with result.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=2)
            f.write('\n')
    else:
        require(not sys.argv[1:] and json.loads(result.read_bytes())==report())
        print('Verified two cycles of 24 three-policy blocks, three pilot series and 160 update pairs.')
