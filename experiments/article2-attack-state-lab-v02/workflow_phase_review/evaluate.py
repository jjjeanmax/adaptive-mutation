"""Score already-issued phase sets against independently adjudicated intervals."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
import json

from workflow_queue_context.score import anchored, parse, pinned


PHASES = tuple(f'q{i}' for i in range(6))
CONTEXTS = ('benign', 'incident', 'unknown')
EVIDENCE_TYPES = {'context_review', 'phase_review'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def natural(value):
    return type(value) is int and value >= 0


def names(value):
    return isinstance(value, list) and all(type(s) is str and s.strip() for s in value) and len(set(value)) == len(value)


def binding(row):
    values = row.get('binding')
    require(isinstance(values,(list,tuple)) and len(values)==5 and
            all(type(v) is str and v.strip() for v in values),'invalid entity/SID/epoch/scope/clock binding')
    return tuple(values)


def roster_index(roster):
    result = {}
    for row in roster:
        key = binding(row)
        origin, period, count = (row[k] for k in ('origin_ns','period_ns','tick_count'))
        require(key not in result and natural(origin) and natural(period) and period > 0 and natural(count),
                'duplicate enrollment or invalid clock grid')
        # start+period is the first decision. Caller may delimit a partial final interval explicitly.
        end = row.get('end_ns', origin+count*period+1)
        require(natural(end) and origin+count*period < end <= origin+(count+1)*period, 'invalid registered end')
        result[key] = (origin, period, count, end)
    return result


def pred_index(rows, roster, timing_mode):
    result = {}
    referenced = set()
    for row in rows:
        key = binding(row)
        require(key in roster, 'prediction not in enrollment')
        origin, period, count, _ = roster[key]
        t, issued, phases = (row[k] for k in ('tick_ns','issued_ns','phases'))
        require(natural(t) and origin<t<=origin+count*period and
                (t-origin)%period==0 and (key,t) not in result and (
                    (natural(issued) and issued >= t) or (timing_mode=='retrospective' and issued is None)),
                'duplicate, off-grid or acausal prediction')
        require(names(phases) and all(p in PHASES for p in phases),'invalid candidate phases')
        telemetry = row.get('telemetry','unknown')
        require(telemetry in ('observed','unavailable','unknown'),'invalid telemetry status')
        sources = row.get('evidence_ids',[])
        require(names(sources),'invalid online source identifiers')
        referenced.update(sources)
        result[key,t] = (tuple(phases),issued,telemetry)
    return result, referenced


def truth_index(truth, roster, referenced):
    intervals = defaultdict(list)
    if truth == []:
        return intervals
    require(isinstance(truth,dict) and {'intervals','evidence','online_source_ids'} <= truth.keys(),
            'adjudication requires an independent evidence registry')
    sources = truth['online_source_ids']
    online = truth.get('online_evidence',{})
    require(names(sources) and isinstance(online,dict) and referenced <= online.keys(),
            'unregistered online evidence')
    online_digests = set()
    for ref, record in online.items():
        require(type(ref) is str and ref.strip() and record.get('source_id') in sources,'unregistered online source')
        digest = record.get('sha256','')
        require(type(digest) is str and len(digest)==64 and all(v in '0123456789abcdef' for v in digest),
                'invalid online source digest')
        online_digests.add(digest)
    require(isinstance(truth['evidence'],dict) and isinstance(truth['intervals'],list),'invalid adjudication manifest')
    origins = {k:set() for k in EVIDENCE_TYPES}
    roles = {k:set() for k in EVIDENCE_TYPES}
    for ref, record in truth['evidence'].items():
        kind, origin, authority, digest = (record[k] for k in ('kind','source_id','authority','sha256'))
        require(type(ref) is str and ref.strip() and kind in EVIDENCE_TYPES and
                all(type(s) is str and s.strip() for s in (origin,authority)) and
                ref not in online and ref not in sources and origin not in sources, 'adjudication overlaps online source')
        require(type(digest) is str and len(digest)==64 and all(v in '0123456789abcdef' for v in digest)
                and digest not in online_digests,
                'invalid evidence digest')
        value = record.get('value')
        require(value in (('benign','incident') if kind=='context_review' else PHASES),
                'adjudication must attest a particular value')
        require(binding(record) in roster and natural(record.get('start_ns')) and natural(record.get('end_ns'))
                and record['start_ns']<record['end_ns'],'invalid evidence scope or interval')
        roles[kind].add(digest)
        origins[kind].add(origin)
    require(not (roles['context_review'] & roles['phase_review'] or
                 origins['context_review'] & origins['phase_review']),
            'context and phase evidence not independently sourced')
    for row in truth['intervals']:
        key = binding(row)
        require(key in roster, 'unregistered truth binding')
        require(bool(sources),'labeled enrollment requires attested online source identity')
        start, end, context, phase = (row[k] for k in ('start_ns','end_ns','context','phase'))
        require(natural(start) and natural(end) and roster[key][0]<=start<end<=roster[key][3],
                'truth outside registered horizon')
        require(context in CONTEXTS and (phase is None or phase in PHASES), 'invalid ground truth')
        for field, known, kind, value in (('context_evidence_id',context!='unknown','context_review',context),
                                          ('phase_evidence_id',phase is not None,'phase_review',phase)):
            ref = row.get(field)
            record = truth['evidence'].get(ref,{}) if isinstance(ref,str) else {}
            valid = (record.get('kind')==kind and record.get('value')==value and binding(record)==key and
                     record['start_ns']<=start<end<=record['end_ns'])
            require(valid if known else ref is None, 'missing, mislabeled or excess evidence')
        onset_known = row.get('onset_confirmed',False)
        require(type(onset_known) is bool and (not onset_known or phase is not None),'invalid phase onset flag')
        intervals[key].append((start,end,context,phase,onset_known))
    for seq in intervals.values():
        seq.sort(key=lambda interval: interval[0])
        require(all(a[1]<=b[0] for a,b in zip(seq,seq[1:])),'overlapping independent labels')
    return intervals


def status(point):
    if point is None:
        return 'missing'
    phases = point[0]
    return 'empty_set' if not phases else 'singleton' if len(phases)==1 else 'ambiguous'


def ratio(numerator, denominator):
    return numerator/denominator if denominator else None


def summary(counts):
    total, known = counts['enrolled_ticks'], counts['known_phase_ticks']
    return {
        **{k:counts[k] for k in (
            'enrolled_ticks','recorded_ticks','issued_ticks','unknown_issue_ticks','missing','singleton',
            'ambiguous','empty_set','late_issue_ticks',
            'known_phase_ticks','unknown_phase_ticks','known_recorded','known_recorded_set_size',
            'known_issued','known_singleton','known_set_contains_truth',
            'known_issued_set_size','known_singleton_correct','known_late_singleton_correct',
            'observed','unavailable','unknown_telemetry')},
        'record_coverage':ratio(counts['recorded_ticks'],total),
        'issuance_coverage':ratio(counts['issued_ticks'],total) if not counts['unknown_issue_ticks'] else None,
        'ambiguity_fraction_enrolled':ratio(counts['ambiguous'],total),
        'empty_set_fraction_enrolled':ratio(counts['empty_set'],total),
        'singleton_coverage_known':ratio(counts['known_singleton'],known),
        'set_contains_truth_all_known':ratio(counts['known_set_contains_truth'],known),
        'mean_set_size_known_issued':ratio(counts['known_issued_set_size'],counts['known_issued']),
        'mean_set_size_known_recorded':ratio(counts['known_recorded_set_size'],counts['known_recorded']),
        'singleton_accuracy_all_known':ratio(counts['known_singleton_correct'],known),
        'singleton_accuracy_among_known_singletons':ratio(counts['known_singleton_correct'],counts['known_singleton']),
    }


def phase_episodes(intervals):
    seq = []
    for start,end,context,phase,confirmed in intervals:
        if seq and seq[-1][1]==start:
            if seq[-1][3]==phase and phase is not None:
                # Do not count separate annotation rows within one continuous phase twice.
                seq[-1][1] = end
                seq[-1][2].add(context)
                continue
            confirmed |= seq[-1][3] is not None and phase is not None
        seq.append([start,end,{context},phase,confirmed])
    return [s for s in seq if s[3] is not None]


def episode_record(key, episode, grid, predictions):
    start,end,contexts,phase,onset_known = episode
    origin,period,count,_ = grid
    first = max(1, (start-origin+period-1)//period)
    last = min(count, (end-1-origin)//period)
    matching = []
    for i in range(first,last+1):
        t = origin+i*period
        point = predictions.get((key,t))
        if point and point[0]==(phase,):
            matching.append((point[1],t))
    timed = [(issued,t) for issued,t in matching if issued is not None]
    issued,tick = min(timed) if timed else (None,None)
    # An untimed row could have preceded the first timestamped match only after its own tick.
    uncertain = any(i is None and (issued is None or t < issued) for i,t in matching)
    if uncertain:
        issued,tick = None,None
    return {'binding':list(key),'start_ns':start,'end_ns':end,'phase':phase,'contexts':sorted(contexts),
            'onset_known':onset_known,'enrolled_ticks':max(0,last-first+1),
            'has_correct_singleton_record':bool(matching),'first_correct_issue_timing_unknown':uncertain,
            'first_correct_singleton_issued_ns':issued,'original_tick_ns':tick,
            'issued_before_annotated_end':issued < end if issued is not None else None,
            'issue_delay_from_onset_ns':issued-start if onset_known and issued is not None else None}


def evaluate(roster, predictions, truth, *, timing_mode='live'):
    """Score the enrolled grid. Only retrospective rows may have unobserved issuance times."""
    require(timing_mode in ('live','retrospective'),'invalid timing mode')
    enroll = roster_index(roster)
    points, origins = pred_index(predictions,enroll,timing_mode)
    windows = truth_index(truth,enroll,origins)
    counts = {k:Counter() for k in ('all',*CONTEXTS)}
    matrix = {c:Counter() for c in PHASES}
    episodes = []
    for key, grid in enroll.items():
        origin,period,n,_ = grid
        seq = windows[key]
        starts = [r[0] for r in seq]
        for i in range(1,n+1):
            t = origin+i*period
            k = bisect_right(starts,t)-1
            ctx,gt = seq[k][2:4] if k>=0 and t<seq[k][1] else ('unknown',None)
            point = points.get((key,t))
            label = status(point)
            predicted,issued,telemetry = point or ((),None,None)
            late = issued is not None and issued-t > period
            for stratum in ('all',ctx):
                dst = counts[stratum]
                dst['enrolled_ticks'] += 1
                dst[label] += 1
                dst['recorded_ticks'] += int(point is not None)
                dst['issued_ticks'] += int(issued is not None)
                dst['unknown_issue_ticks'] += int(point is not None and issued is None)
                dst['late_issue_ticks'] += int(late)
                if telemetry is not None:
                    dst[telemetry if telemetry!='unknown' else 'unknown_telemetry'] += 1
                if gt is None:
                    dst['unknown_phase_ticks'] += 1
                else:
                    dst['known_phase_ticks'] += 1
                    dst['known_recorded'] += int(point is not None)
                    dst['known_issued'] += int(issued is not None)
                    dst['known_set_contains_truth'] += int(gt in predicted)
                    dst['known_recorded_set_size'] += len(predicted)
                    dst['known_issued_set_size'] += len(predicted) if issued is not None else 0
                    dst['known_singleton'] += int(label=='singleton')
                    dst['known_singleton_correct'] += int(predicted==(gt,))
                    dst['known_late_singleton_correct'] += int(predicted==(gt,) and late)
            if gt is not None:
                matrix[gt][predicted[0] if label=='singleton' else label] += 1
        episodes.extend(episode_record(key,r,grid,points) for r in phase_episodes(seq))
    delays = [r['issue_delay_from_onset_ns'] for r in episodes if r['issue_delay_from_onset_ns'] is not None]
    return {
        'timing_mode':timing_mode,'enrolled_sessions':len(enroll),'by_context':{k:summary(v) for k,v in counts.items()},
        'matrix_known_truth':{p:{k:matrix[p][k] for k in (*PHASES,'empty_set','ambiguous','missing')} for p in PHASES},
        'phase_episodes':{
            'labeled':len(episodes),'with_enrolled_tick':sum(r['enrolled_ticks']>0 for r in episodes),
            'known_onset':sum(r['onset_known'] for r in episodes),
            'undetected':sum(not r['has_correct_singleton_record'] for r in episodes),
            'first_correct_issue_timing_unknown':sum(r['first_correct_issue_timing_unknown'] for r in episodes),
            'first_correct_issued_after_or_at_end':sum(r['first_correct_singleton_issued_ns'] is not None
                                                       and not r['issued_before_annotated_end'] for r in episodes),
            'known_onset_with_issued_singleton':len(delays),
            'median_issue_delay_ns_conditional_on_known_detected_onset':median(delays) if delays else None,
            'records':episodes}}


def resolve_attestation(document, ref, index):
    """Derive the scored label from the keyed assertion in the pinned reviewer document."""
    require(isinstance(document, dict) and document.get('profile')=='Lab02-independent-attestation/1'
            and isinstance(document.get('assertions'), dict), 'invalid primary attestation document')
    assertion = document['assertions'].get(ref)
    required = {'kind','value','binding','start_ns','end_ns'}
    require(isinstance(assertion, dict) and required <= assertion.keys()
            and not assertion.keys() - required - {'onset_ns'}, 'missing or malformed attested assertion')
    derived = {**assertion, 'source_id':document.get('source_id'), 'authority':document.get('authority')}
    for field in ('source_id','authority'):
        require(type(derived[field]) is str and derived[field].strip(), 'missing authority or source in primary record')
    require(natural(derived['start_ns']) and natural(derived['end_ns']) and derived['start_ns']<derived['end_ns'],
            'invalid interval in primary record')
    if 'onset_ns' in derived:
        require(derived['kind']=='phase_review' and natural(derived['onset_ns'])
                and derived['onset_ns']==derived['start_ns'], 'invalid asserted phase onset')
    for field, value in index.items():
        if field in ('sha256','file'):
            continue
        # Equality alone conflates bool/int in JSON time fields.
        require(field in derived and type(value) is type(derived[field]) and value==derived[field],
                'adjudication index differs from primary assertion')
    return {**derived, 'file':index['file'], 'sha256':index['sha256']}


def load_archive(folder, manifest_sha):
    folder = Path(folder).resolve(strict=True)
    manifest = parse(pinned(anchored(folder,'manifest.json'),manifest_sha))
    profile = manifest.get('profile')
    require(profile in ('Lab02-phase-review/1','Lab02-phase-review/2'),'unknown archive format')
    files = manifest['files_sha256']
    require(set(files)=={'roster.json','predictions.jsonl','truth.json'},'incomplete archive')
    paths = {name:anchored(folder,name) for name in files}
    raw = {name:pinned(path,files[name]) for name,path in paths.items()}
    truth = parse(raw['truth.json'])
    require(isinstance(truth,dict),'expected a truth manifest')
    for ref in truth.get('online_evidence',{}).values():
        pinned(anchored(folder,ref['file']),ref['sha256'])
    documents = {}
    resolved = {}
    for ref_id, ref in truth['evidence'].items():
        path = anchored(folder, ref['file'])
        require(path not in paths.values() and path!=folder/'manifest.json' and
                ref['sha256'] not in files.values(),'ground truth derived from model archive')
        if profile == 'Lab02-phase-review/1':
            pinned(path, ref['sha256'])
        else:
            fingerprint = path, ref['sha256']
            if fingerprint not in documents:
                documents[fingerprint] = parse(pinned(*fingerprint))
            resolved[ref_id] = resolve_attestation(documents[fingerprint], ref_id, ref)
    if profile == 'Lab02-phase-review/2':
        truth = {**truth, 'evidence': resolved}
        for interval in truth['intervals']:
            if interval.get('onset_confirmed') is True:
                source = resolved.get(interval.get('phase_evidence_id'), {})
                require('onset_ns' in source and source['onset_ns']==interval.get('start_ns'),
                        'claimed onset not confirmed by the primary phase record')
    roster = parse(raw['roster.json'])
    predictions = [parse(row) for row in raw['predictions.jsonl'].splitlines()]
    timing_mode = manifest.get('timing_mode','live')
    return manifest, roster, predictions, truth, timing_mode


def score_archive(folder, manifest_sha, *, paired=False):
    _, roster, predictions, truth, timing_mode = load_archive(folder, manifest_sha)
    if paired:
        from .compare_context import compare
        return compare(roster, predictions, truth, timing_mode=timing_mode)
    return evaluate(roster, predictions, truth, timing_mode=timing_mode)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive',type=Path)
    parser.add_argument('--manifest-sha256',required=True)
    parser.add_argument('--paired', action='store_true', help='compare archived context-only and context-plus-work predictions')
    options = parser.parse_args()
    print(json.dumps(score_archive(options.archive,options.manifest_sha256,paired=options.paired),indent=2,allow_nan=False))
