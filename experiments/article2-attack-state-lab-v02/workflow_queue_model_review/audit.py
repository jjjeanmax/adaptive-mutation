"""Post-TEST audit of the released W-Q4-L measurements. No acquisition or model promotion."""
from collections import Counter, defaultdict
from pathlib import Path
from statistics import fmean, median
import argparse
import gzip
import json
import math

from workflow_queue_admission_fit import fit
from workflow_queue_admission_fit.model import CODES, NAMES, logit, sigmoid
from workflow_queue_admission_fit.score import phase


MODEL_SHA = '2f016e46e3476e82fdabfad8b0cc03243d8a68bf5baa74c61d08deefbc605250'
TEST_REPORT_SHA = '7da6937d9e13c3af52bd6f05a6ffd7af7b15a8ef3f0ccf433771fa741b7842e0'
HERE = Path(__file__).resolve().parent
STRATA = ('all', 'ordinary', 'silence', 'restored', 'available')


def pinned_json(path, expected):
    if fit.sha(path) != expected:
        raise ValueError(f'publication digest mismatch: {path}')
    return json.loads(path.read_bytes())


def read_archives():
    frozen = pinned_json(fit.HERE / 'frozen.json', MODEL_SHA)
    test = pinned_json(fit.HERE / 'measured/result.json', TEST_REPORT_SHA)
    data = {}
    test_archives = []
    cohort_sids = set()
    inputs = {**frozen['development_input_sha256'], 'TEST': test['test_input_sha256']}
    for split, pins in inputs.items():
        rows = {c: [] for c in CODES}
        if len(pins) != 12:
            raise ValueError('incomplete cohort')
        for name, digest in sorted(pins.items()):
            path = fit.HERE / 'measured' / split / name
            if fit.sha(path) != digest:
                raise ValueError(f'changed physical capture: {name}')
            with gzip.open(path, 'rt', encoding='utf-8') as file:
                group = json.load(file)
            if len(set(group['sid'])) != 2 or cohort_sids.intersection(group['sid']):
                raise ValueError('session identity reused')
            cohort_sids.update(group['sid'])
            for actor, t, code, x, y, negative in fit.examples(group):
                rows[code].append((group['sid'][actor], t, x, y, negative))
            if split == 'TEST':
                test_archives.append(group)
        data[split] = rows
    return frozen, data, test_archives


def support(train, test):
    known = {x for _, _, x, _, _ in train}
    counts = Counter(x for _, _, x, _, _ in test)
    novel = counts.keys() - known
    return {
        'distinct_train': len(known), 'distinct_test': len(counts),
        'distinct_test_seen_in_train': len(counts) - len(novel),
        'unique_to_train': len(known - counts.keys()), 'test_ticks': sum(counts.values()),
        'test_ticks_seen_in_train': sum(n for x, n in counts.items() if x in known),
        'novel_test_vectors_and_frequency': [[list(x), counts[x]] for x in sorted(novel)],
    }


def onset(call, events):
    actor, code, _, _, entry_lo, entry_hi, return_lo, return_hi = call
    incoming = [(t, r) for t, r, points in events[actor] if entry_hi <= t < return_lo and points[code]]
    if not incoming:
        return None
    t, arrival = min(incoming)
    # Output is associated with its original tick. Racing a return changes actionable timeliness.
    return {'tick_min_ns': t-entry_hi, 'tick_max_ns': t-entry_lo,
            'received_min_ns': arrival-entry_hi, 'received_max_ns': arrival-entry_lo,
            'received_while_definitely_active': arrival < return_lo,
            'received_after_definite_return': arrival >= return_hi,
            'received_during_return_bracket': return_lo <= arrival < return_hi}


def onset_report(raw):
    groups = defaultdict(list)
    interruptions = {code: Counter() for code in CODES}
    for archive in raw:
        events = defaultdict(list)
        for arrival, actor, mode, tick, _, a, b, _, *_ in archive['events']:
            if mode == 'fit':
                events[actor].append((tick, arrival, {'A': a, 'B': b}))
        by_session = defaultdict(list)
        for call in archive['calls']:
            actor, code, pages, _, entry_lo, entry_hi, return_lo, return_hi = call
            if pages != 3:
                continue
            by_session[actor, code].append((entry_lo, return_hi))
            stratum = phase(entry_hi)
            if stratum != phase(entry_lo):
                stratum = 'entry_straddles_boundary'
            result = onset(call, events)
            groups[code, stratum].append(result)
            if stratum in ('ordinary', 'restored'):
                groups[code, 'ordinary_or_restored'].append(result)
            if stratum == 'silence':
                interruptions[code]['started_in_silence'] += 1
                interruptions[code]['ended_in_silence'] += int(phase(return_hi) == 'silence')
                interruptions[code]['still_active_after_silence'] += int(phase(return_lo) == 'restored')
        for intervals in by_session.values():
            seq = sorted(intervals)
            if any(a[1] > b[0] for a, b in zip(seq, seq[1:])):
                raise ValueError('same-code caller intervals overlap; call attribution would be ambiguous')
    output = {}
    for (code, stratum), all_calls in sorted(groups.items()):
        found = [r for r in all_calls if r is not None]
        output[f'{code}/{stratum}'] = {
            'target_calls': len(all_calls), 'detected_with_original_tick_in_inner_interval': len(found),
            'undetected': len(all_calls)-len(found),
            'delivered_while_definitely_active': sum(r['received_while_definitely_active'] for r in found),
            'delivered_after_definite_return': sum(r['received_after_definite_return'] for r in found),
            'delivered_in_return_bracket': sum(r['received_during_return_bracket'] for r in found),
            'conditional_median_ns': {k: median(r[k] for r in found) if found else None
                                      for k in ('tick_min_ns','tick_max_ns','received_min_ns','received_max_ns')},
        }
    return {'by_start_period': output, 'silence_call_outcomes': interruptions}


def stratified(rows, head, temperature, threshold):
    selected = defaultdict(list)
    neg_sessions = set()
    alarm_sessions = set()
    for sid, t, x, truth, negative in rows:
        z = logit(head, x)/temperature
        pr = sigmoid(z)
        point = int(pr >= threshold)
        if negative:
            neg_sessions.add(sid)
            if point:
                alarm_sessions.add(sid)
        period = phase(t)
        for name in (('all', period) if period == 'silence' else ('all', period, 'available')):
            selected[name].append((truth, point, z, pr))
    metrics = {}
    for name in STRATA:
        records = selected[name]
        known = [r for r in records if r[0] is not None]
        cells = Counter((truth, pred) for truth, pred, _, _ in known)
        metrics[name] = {
            'n':len(records), 'known':len(known), 'TP':cells[1,1], 'FN':cells[1,0],
            'FP':cells[0,1], 'TN':cells[0,0],
            'Brier':fmean((p-y)**2 for y, _, _, p in known) if known else None,
            'log_loss':fmean(fit.bce(z, y) for y, _, z, _ in known) if known else None,
        }
    return {'strata': metrics, 'wholly_negative_sessions_ever_marked': len(alarm_sessions),
            'wholly_negative_sessions':len(neg_sessions)}


def restricted(rows, removed):
    return [(sid,t,tuple(v if i not in removed else 0 for i,v in enumerate(x)),y,negative)
            for sid,t,x,y,negative in rows]


def estimate(train, calibration, policy):
    head = fit.fit_head(train)
    logits = [(logit(head, x), y) for _, _, x, y, _ in calibration if y is not None]
    temp = min(fit.TEMPS, key=lambda a: (sum(fit.bce(z/a, y) for z, y in logits), abs(a-1), a))
    recorded = [(sid, sigmoid(logit(head, x)/temp), y, n) for sid, _, x, y, n in policy]
    negatives = {sid for sid, _, _, n in recorded if n}
    candidates = []
    for i in range(1,21):
        marked = [r for r in recorded if r[1] >= i/20]
        alarms = {sid for sid, _, _, n in marked if n}
        if len(alarms)*20 <= len(negatives):
            candidates.append((-sum(y == 1 for _, _, y, _ in marked), sum(y == 0 for _, _, y, _ in marked),
                               abs(i-10), -i, i/20))
    return head, temp, min(candidates)[-1]


def ablations(data, code, frozen):
    removed_sets = {'full': (), 'omit_all_initial_depths': tuple(range(6,10)),
                    'omit_all_remaining_depths': tuple(range(2,6)), 'quality_only': tuple(range(2,10))}
    removed_sets.update({f'omit_{name}': (i,) for i, name in enumerate(NAMES)})
    out = {}
    full_decisions = []
    for name, removed in removed_sets.items():
        train, cal, policy = (restricted(data[s][code], removed) for s in fit.SPLITS)
        h, temp, threshold = estimate(train, cal, policy)
        if name == 'full' and (not math.isclose(h['intercept'], frozen['intercept'], abs_tol=1e-10)
                or any(not math.isclose(w, v, abs_tol=1e-10) for w,v in zip(h['weights'],frozen['weights'],strict=True))
                or (temp, threshold) != (frozen['temperature'], frozen['threshold'])):
            raise ValueError('full analysis does not reproduce original trained model')
        test = restricted(data['TEST'][code], removed)
        result = stratified(test, h, temp, threshold)
        decisions = [int(sigmoid(logit(h,x)/temp) >= threshold) for _,_,x,_,_ in test]
        if name == 'full':
            full_decisions = decisions
        disagree = sum(a != b for a,b in zip(full_decisions, decisions, strict=True))
        out[name] = {'removed_columns':[NAMES[i] for i in removed], 'temperature':temp,
                     'threshold':threshold, 'test_points_different_from_full':disagree, **result}
    return out


def zero_event_limit(n, alpha):
    if n <= 0 or not 0 < alpha < 1:
        raise ValueError('invalid binomial arguments')
    return -math.expm1(math.log(alpha)/n)


def confidence(raw, code):
    sessions = 0
    groups = set()
    for group in raw:
        for actor in range(len(group['sid'])):
            if any(r[0] == actor and r[1] == code and r[2] == 3 for r in group['calls']):
                continue
            if any(r[1] == actor and r[2] == 'fit' and r[5+CODES.index(code)] for r in group['events']):
                raise ValueError('zero-alarm formula cannot be used with observed alarms')
            sessions += 1
            groups.add(group['group'])
    return {'wholly_negative_sessions': sessions, 'k':0, 'eligible_groups': len(groups),
            'per_code_95_upper_iid_session': zero_event_limit(sessions, 0.05),
            'per_code_95_upper_iid_group_any_alarm': zero_event_limit(len(groups), 0.05),
            'simultaneous_95_bonferroni_upper_iid_session': zero_event_limit(sessions,0.025),
            'minimum_zero_events_for_upper_5pct_iid_per_code': math.ceil(math.log(0.05)/math.log(0.95)),
            'minimum_zero_events_for_upper_5pct_iid_simultaneously': math.ceil(math.log(0.025)/math.log(0.95))}


def audit():
    frozen, data, raw = read_archives()
    out = {'analysis':'Exploratory reanalysis of archived original TEST; no new model selected.',
           'model_sha256':MODEL_SHA,'primary_report_sha256':TEST_REPORT_SHA,'features':NAMES,
           'feature_support':{},'first_detection':onset_report(raw),'feature_ablation':{},
           'temperature':{},'zero_session_alarm_bounds':{}}
    miss_all = miss_silence = 0
    for c, h in frozen['heads'].items():
        dev = data['TRAIN'][c]
        test = data['TEST'][c]
        out['feature_support'][c] = support(dev, test)
        before = stratified(test, h, 1, h['threshold'])
        after = stratified(test, h, h['temperature'], h['threshold'])
        out['temperature'][c] = {'unscaled':before,'scaled':after,'T':h['temperature'],'cutoff':h['threshold']}
        out['feature_ablation'][c] = ablations(data, c, h)
        out['zero_session_alarm_bounds'][c] = confidence(raw, c)
        miss_all += after['strata']['all']['FN']
        miss_silence += after['strata']['silence']['FN']
    out['missed_active_ticks_pooled_over_codes'] = {'silence':miss_silence,'all':miss_all}
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true',help='create a new result file')
    args = parser.parse_args()
    computed = audit()
    output = HERE / 'result.json'
    if args.write:
        with output.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(computed,f,indent=2,sort_keys=True,allow_nan=False)
            f.write('\n')
    else:
        from workflow_queue_admission_fit.reproduce import compare
        compare(json.loads(output.read_bytes()),json.loads(json.dumps(computed)),output.name)
    print(json.dumps({k: computed[k] for k in ('feature_support','missed_active_ticks_pooled_over_codes')}))


if __name__ == '__main__':
    main()
