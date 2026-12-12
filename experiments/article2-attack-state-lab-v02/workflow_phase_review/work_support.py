"""Availability of a target-token work witness on the previously captured restart series."""
import argparse
from collections import Counter, defaultdict
import gzip
import hashlib
import json
from pathlib import Path

from workflow_queue_sensor_restart.design import BOUNDS, MS, PERIOD, TICKS
from workflow_queue_sensor_restart.score import score as original_score
from workflow_queue_transfer_review.score import stats
from .relation import Observation


HERE = Path(__file__).resolve().parent
MEASURED = HERE.parent / 'workflow_queue_sensor_restart' / 'measured'


def replay(sid, epoch, reads):
    """Only live-input fields enter Observation. Its issue/receive time is unmeasured."""
    observer = Observation(sid, epoch)
    index = 0
    result = {}
    for tick in range(PERIOD, (TICKS+1)*PERIOD, PERIOD):
        while index < len(reads) and reads[index][1] < tick:
            src, ingress, rev, items = reads[index]
            if observer.receive(sid, epoch, rev, src, ingress, items) != 'queued':
                raise ValueError('registered source snapshot rejected')
            index += 1
        observer.snapshot_status(tick)
        result[tick] = (observer.last_source, dict(observer.active_tokens))
    return result


def physical_lifetimes(revisions):
    # Kept separate from replay: admissions and completions here are scoring evidence only.
    lifetimes, previous = {}, set()
    for stamp, _, items in revisions:
        current = {token for _,token,_ in items}
        for code, token, depth in items:
            if token not in previous:
                if token in lifetimes:
                    raise ValueError('token reused in one epoch')
                lifetimes[token] = [code, depth, stamp, None]
        for token in previous - current:
            lifetimes[token][3] = stamp
        previous = current
    if previous:
        raise ValueError('unfinished physical work')
    return lifetimes


def call_window(call, limits):
    low, high = limits
    start, _, returned, end = call[4:]
    if end <= low:
        return 'before'
    if start > high:
        return 'after'
    if low < start and end <= high:
        return 'inside'
    if low < start <= high < returned:
        return 'cross'
    return 'other'


def match_targets(calls, tokens):
    # Each SID/epoch owns one client and service. Check the planned uniqueness against
    # actual independent client time brackets and the complete server token inventory.
    targets = [call for call in calls if call[2] == 3]
    matches = []
    for call in targets:
        _, code, depth, _, lo, _, _, hi = call
        candidates = [tk for tk,(kind,d,birth,death) in tokens.items()
                      if (kind,d) == (code,depth) and lo <= birth <= death <= hi]
        matches.append(candidates)
    owners = Counter(tk for candidates in matches for tk in candidates)
    for i, (call,candidates) in enumerate(zip(targets,matches,strict=True)):
        overlaps = any(call[1] == other[1] and call[4] < other[7] and other[4] < call[7]
                       for j,other in enumerate(targets) if i != j)
        unique = len(candidates) == 1 and owners[candidates[0]] == 1 and not overlaps
        yield call, candidates, unique


def score_call(call, candidates, unique, timeline, arrivals):
    _, code, _, _, _, inner, returned, _ = call
    out = Counter(calls=1, unique_token=int(unique), unresolved=int(not unique), known_active_ticks=0,
                  baseline_received_before_return_ticks=0, learned_positive_before_return_ticks=0,
                  matched_evidence_ticks=0)
    supported = set()
    first_supported_arrival = None
    for tick,(source,active) in timeline.items():
        if not inner <= tick < returned:
            continue
        arrival, point = arrivals[tick]
        out['known_active_ticks'] += 1
        if arrival >= returned:
            continue
        out['baseline_received_before_return_ticks'] += 1
        out['learned_positive_before_return_ticks'] += int(point[code] == 1)
        if source is not None and inner <= source <= tick:
            matched = active[code].intersection(candidates)
            supported.update(matched)
            if unique and matched:
                out['matched_evidence_ticks'] += 1
                first_supported_arrival = (arrival if first_supported_arrival is None
                                           else min(first_supported_arrival, arrival))
    # A missing match leaves the conservative upper bound open. An ambiguous match
    # can support at most one call and cannot contribute a uniquely attributed success.
    success = bool(supported)
    out['unique_supported_calls_lower'] = int(unique and success)
    out['possible_supported_calls_upper'] = int(success or not candidates)
    out['learned_positive_before_return_calls'] = int(out['learned_positive_before_return_ticks'] > 0)
    return out, None if first_supported_arrival is None else first_supported_arrival-inner


def audit():
    original = json.loads((MEASURED/'result.json').read_bytes())
    if original_score() != original:
        raise ValueError('registered source, receiver, or independent truth differs')
    groups, all_codes = defaultdict(Counter), defaultdict(Counter)
    delays = defaultdict(list)
    unmatched_positives = []
    for name,pin in original['archive_sha256'].items():
        raw = (MEASURED/name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != pin:
            raise ValueError('wrong acquisition bytes')
        g = json.loads(gzip.decompress(raw))
        series = replay(g['sid'],g['epoch'],g['source_reads'])
        receiver = {tick:(arrival,row['point']) for arrival,method,tick,_,row in g['external'] if method=='fit'}
        if set(series) != set(receiver):
            raise ValueError('incomplete paired grid')
        spans = physical_lifetimes(g['physical_revisions'])
        limits = tuple(x*MS for x in BOUNDS[g['profile']])
        for call,candidates,unique in match_targets(g['calls'],spans):
            outcome, elapsed = score_call(call,candidates,unique,series,receiver)
            code, period = call[1], call_window(call,limits)
            key = f"{g['arm']}/{code}/{period}"
            groups[f"{g['profile']}/{key}"].update(outcome)
            all_codes[key].update(outcome)
            if elapsed is not None:
                delays[key].append(elapsed)
            if unique and outcome['learned_positive_before_return_calls'] and not outcome['matched_evidence_ticks']:
                unmatched_positives.append({'group':g['group'],'profile':g['profile'],'arm':g['arm'],
                                            'code':code,'observed_period':period})
    return {'version':'lab02.work-token-prerequisite/1', 'analysis':'retrospective',
            'archive_summary_sha256':hashlib.sha256((MEASURED/'result.json').read_bytes()).hexdigest(),
            'enrolled_sessions':sum(original['components'].values()), 'total_file_service_calls':original['calls'],
            'phase_truth_ticks':0, 'new_observer_issue_delay_ns':None,
            'by_profile_arm_code_period':dict(groups),'by_arm_code_period':dict(all_codes),
            'first_historical_W_receipt_delay_ns_on_supported_tick':{k:stats(delays[k]) for k in all_codes},
            'positive_point_without_support_for_uniquely_matched_call':unmatched_positives}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    output = audit()
    path = HERE/'work_support.json'
    if args.save:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(output,f,sort_keys=True,indent=2,allow_nan=False)
            f.write('\n')
    elif output != json.loads(path.read_bytes()):
        raise SystemExit('work support summary differs')
    print(json.dumps({k:v for k,v in output['by_arm_code_period'].items() if k.endswith('/cross')}))
