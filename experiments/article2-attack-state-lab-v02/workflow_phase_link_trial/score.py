"""Reproduce causal predictions and compare independently completed child transactions."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
import gzip
from hashlib import sha256
import json
from statistics import median

from workflow_phase_controlled.design import EXPECTED, canonical
from .observer import Observer
from .study import ARMS, HERE, MS, PLAN, PRIVATE_DEST, registered, schedule


def must(condition, detail):
    if not condition:
        raise ValueError(detail)


def independent_phase(stage, books):
    name = stage['resource']
    must(name in ('shelf', 'sample') and EXPECTED[name] == stage['parts'], 'unexpected readback')
    destination = stage['private_destination']
    must(PRIVATE_DEST[stage['private_purpose']] == destination, 'unknown private purpose')
    matched = [receipt for receipt in books[destination] if receipt['child'] == stage['child']]
    must(len(matched) == 1 and matched[0]['parts'] == stage['parts'] and
         sha256(canonical(matched[0])).hexdigest() == stage['receipt_sha256'], 'private receipt mismatch')
    return 'q0' if destination == PRIVATE_DEST['routine'] else {'shelf': 'q3', 'sample': 'q5'}[name]


def stage_rows(g, ref, case):
    job, facility, order = case
    must(ref['sid'] == g['sid'] and ref['parent_task'] == g['parent_task'] and
         (ref['private_job'], ref['order']) == (job, order), 'session mismatch')
    books = ref['private_receipts']
    all_receipts = [row for rows in books.values() for row in rows]
    must(len(all_receipts) == PLAN['stages'] and
         all((r['sid'], r['parent_task']) == (g['sid'], g['parent_task']) for r in all_receipts),
         'unbound private ledger')
    enroll = [event for event in g['events'] if event['kind'] == 'enroll']
    must(len(enroll) == 4 and all(e['facility'] == facility for e in enroll), 'public permit mismatch')
    must(len(ref['stages']) == len(ref['worker_reads']) == PLAN['stages'], 'missing completed stage')
    out = []
    for i, (stage, worker, booking) in enumerate(zip(ref['stages'], ref['worker_reads'], enroll, strict=True)):
        must(stage['slot'] == i and worker['child'] == booking['child'] == stage['child'] and
             worker['parts'] == stage['parts'] and g['origin_ns'] <= stage['switched_ns'] <= booking['source_ns'] <=
             stage['sent_ns'] <= worker['begin_ns'] <= worker['end_ns'] <= stage['returned_ns'], 'stage lineage')
        stop = ref['stages'][i+1]['switched_ns'] if i+1 < len(enroll) else ref['closed_ns']
        must(stage['returned_ns'] < stop, 'coordinator stages overlap')
        must(stage['private_purpose'] == (job if i in (1, 2) else 'routine'), 'registered task routing')
        must(stage['resource'] == {'A':'shelf','B':'sample'}[('A'+order+'B')[i]], 'unexpected operation order')
        out.append(dict(stage, phase=independent_phase(stage, books), stop=stop, worker=worker))
    must(len({r['child'] for r in out}) == len(out), 'child reuse')
    return out


def receipts(g):
    grid = [g['origin_ns'] + i * PLAN['period_ms'] * MS for i in range(1, PLAN['ticks'] + 1)]
    output = {}
    events = g['events']
    must(all(g['origin_ns'] <= e['source_ns'] <= e['available_ns'] for e in events) and
         all(x['available_ns'] <= y['available_ns'] for x, y in zip(events, events[1:])), 'event timing')
    for row in g['deliveries']:
        arm, tick = row['arm'], row['tick_ns']
        key = (arm, tick)
        must(arm in ARMS and tick in grid and key not in output and tick <= row['issued_ns'] <= row['received_ns'],
             'invalid receipt or time')
        output[key] = row
    for arm in ARMS:
        observer = Observer(g, arm, PLAN['max_age_ms']*MS)
        ix = 0
        for tick in grid:
            while ix < len(events) and events[ix]['available_ns'] < tick:
                observer.ingest(events[ix])
                ix += 1
            expected = observer.decide(tick)
            actual = output.get((arm, tick))
            if actual:
                must(all(actual[k] == v for k,v in expected.items()), 'replay differs from archived prediction')
    return grid, output


def note(counter, stage, row):
    counter['opportunities'] += 1
    if row is None:
        counter['missing_receipt'] += 1
        return
    counter['received'] += 1
    if row['child'] != stage['child']:
        counter['foreign_or_missing_child'] += 1
        return
    values, truth = row['phases'], stage['phase']
    counter['bound'] += 1
    counter['set_'+','.join(values)] += 1
    if truth not in values:
        counter['excluded'] += 1
    if len(values) == 1:
        counter['correct_singleton' if values == [truth] else 'wrong_singleton'] += 1
        counter['singleton_'+values[0]] += 1
    else:
        counter['ambiguous'] += 1


def discrete_bound(rows):
    out = {}
    for scope in ('all', 'middle'):
        selected = [r for r in rows if scope == 'all' or 0 < r[1] < 3]
        for visibility in ('with_facility', 'without_facility'):
            grouped = defaultdict(Counter)
            for facility, slot, resource, truth in selected:
                key = (slot, resource, facility) if visibility == 'with_facility' else (slot, resource)
                grouped[key][truth] += 1
            out[scope+'_'+visibility] = dict(total=len(selected), maximum_correct=sum(max(c.values()) for c in grouped.values()),
                                              conflicting_signatures=sum(len(c)>1 for c in grouped.values()),
                                              signatures={'/'.join(map(str,k)):dict(v) for k,v in grouped.items()})
    return out


def score():
    measured = HERE / 'measured'
    registration = registered()
    stage_results, ticks = defaultdict(Counter), defaultdict(Counter)
    phaserows, false_sessions, changes, delays = defaultdict(Counter), defaultdict(Counter), defaultdict(Counter), defaultdict(list)
    label_pairs, sig, missing, hashes, gaps = Counter(), [], [], {}, []
    groups, pair_control, controller_delays = Counter(), defaultdict(Counter), defaultdict(list)
    all_ids, all_children = set(), set()
    for i, case in enumerate(schedule()):
        pp, rp = measured / f'pred-{i:02}.json.gz', measured / f'ref-{i:02}.json'
        if not (pp.is_file() and rp.is_file()):
            missing.append(i)
            continue
        raw = gzip.decompress(pp.read_bytes())
        g, ref = json.loads(raw), json.loads(rp.read_bytes())
        for p in (pp, rp):
            hashes[p.name] = sha256(p.read_bytes()).hexdigest()
        must(g['registration_sha256'] == registration and ref['pred_sha256'] == sha256(raw).hexdigest(),
             'archive binding')
        must(ref['fixed_utc_ns'] <= ref['opened_utc_ns'] and len(g['commit']) == 40, 'fixation metadata')
        grid, rows = receipts(g)
        stages = stage_rows(g, ref, case)
        must(g['sid'] not in all_ids and g['parent_task'] not in all_ids, 'identifier reused between parents')
        all_ids.update((g['sid'], g['parent_task']))
        for stage in stages:
            must(stage['child'] not in all_children, 'child reused between parents')
            all_children.add(stage['child'])
        job, facility, _ = case
        groups['parents'] += 1
        groups[job+'_parents'] += 1
        groups['received_messages'] += len(rows)
        for arm in ARMS:
            if job == 'routine':
                false_sessions[arm]['routine_sessions'] += 1
        false_midpoint, false_all = set(), set()
        for j, stage in enumerate(stages):
            truth = stage['phase']
            sig.append((facility, j, stage['resource'], truth))
            groups[truth+'_stages'] += 1
            mid = (stage['sent_ns'] + stage['returned_ns'] + 1) // 2
            checkpoint = next((t for t in grid if mid <= t < stage['returned_ns']), None)
            correct = {}
            for arm in ARMS:
                row = rows.get((arm,checkpoint))
                note(stage_results[arm], stage, row)
                note(phaserows[arm+':'+truth], stage, row)
                aligned = row and row['child'] == stage['child']
                correct[arm] = bool(aligned and row['phases'] == [truth] and row['received_ns'] < stage['returned_ns'])
                if correct[arm]:
                    stage_results[arm]['correct_singleton_before_return'] += 1
                if job == 'routine' and aligned and len(row['phases']) == 1 and truth not in row['phases']:
                    false_midpoint.add(arm)
                for tick in grid:
                    if stage['switched_ns'] <= tick < stage['stop']:
                        result = rows.get((arm, tick))
                        note(ticks[arm], stage, result)
                        if (job == 'routine' and result and result['child'] == stage['child']
                                and len(result['phases']) == 1 and truth not in result['phases']):
                            false_all.add(arm)
            for comparison in ARMS[1:]:
                a, b = correct[ARMS[0]], correct[comparison]
                pair_control[comparison][('both' if b else 'only_joint') if a else
                                         ('only_control' if b else 'neither')] += 1
            if j:
                prev = stages[j-1]
                pair = prev['phase']+'>'+truth
                label_pairs[pair] += 1
                gaps.append(stage['worker']['begin_ns'] - prev['worker']['end_ns'])
                if prev['phase'] != truth:
                    for arm in ARMS:
                        changes[arm]['changed_boundaries'] += 1
                        good = [r for (a,t),r in rows.items() if a == arm and stage['switched_ns'] <= t and
                                r['received_ns'] < stage['stop'] and r['child'] == stage['child'] and r['phases'] == [truth]]
                        if good:
                            changes[arm]['timely_correct_singleton'] += 1
                            delays[arm].append(min(r['received_ns'] for r in good) - stage['switched_ns'])
                        else:
                            changes[arm]['censored_without_correct_singleton'] += 1
                        # Detect task handoff separately from semantic phase identification.
                        bound = [r['received_ns'] for (a,t),r in rows.items() if a == arm and stage['switched_ns'] <= t
                                 and r['received_ns'] < stage['stop'] and r['child'] == stage['child']]
                        if bound:
                            controller_delays[arm].append(min(bound) - stage['switched_ns'])
        for arm in false_midpoint:
            false_sessions[arm]['with_false_singleton_at_stage_checkpoint'] += 1
        for arm in false_all:
            false_sessions[arm]['with_false_singleton_on_any_grid_tick'] += 1
    for arm in ARMS:
        for field in ('wrong_singleton','correct_singleton','ambiguous','excluded','missing_receipt',
                      'foreign_or_missing_child','correct_singleton_before_return'):
            stage_results[arm].setdefault(field,0)
        for field in ('with_false_singleton_at_stage_checkpoint','with_false_singleton_on_any_grid_tick'):
            false_sessions[arm].setdefault(field,0)
        changes[arm]['correct_singleton_delay_median_ns'] = median(delays[arm]) if delays[arm] else None
        changes[arm]['linked_child_receipt_count'] = len(controller_delays[arm])
        changes[arm]['linked_child_delay_median_ns'] = median(controller_delays[arm]) if controller_delays[arm] else None
    return dict(plan_sessions=PLAN['sessions'], planned_stages=PLAN['sessions']*PLAN['stages'],
                unmeasured_sessions=missing, unmeasured_stages=PLAN['stages']*len(missing), groups=groups,
                stage=stage_results, stage_by_phase=phaserows, coordinator_grid=ticks, routine_false_sessions=false_sessions,
                stage_paired_before_return=pair_control, coordinator_boundary_pairs=label_pairs, changed_boundaries=changes,
                inter_worker_gap_ns=dict(count=len(gaps),minimum=min(gaps,default=None),maximum=max(gaps,default=None)),
                semantic_signature_bound=discrete_bound(sig), sha256=hashes, registration_sha256=registration)


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--save', action='store_true')
    result = json.dumps(score(), ensure_ascii=False, sort_keys=True, indent=2) + '\n'
    if parser.parse_args().save:
        with (HERE/'result.json').open('x',encoding='utf-8',newline='\n') as f:
            f.write(result)
    else:
        print(result)
