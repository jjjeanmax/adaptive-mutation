"""Verify cohort membership and exposure-time overlap using archived data only."""
from argparse import ArgumentParser
from collections import Counter
from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
from uuid import UUID


HERE = Path(__file__).resolve().parent
LAB = HERE.parent
REPORT = HERE / 'source_overlap_v1.json'
COMMON = LAB / 'deployment/corporate-cohort-v4/validation/common20-retrospective-phase-annotation-20261108.json'
H_CASES = LAB / 'deployment/eve-ng-operator/validation/H1-H2-native-two-second-source-observability-20261108.json'


def require(check, text):
    if not check:
        raise ValueError(text)


def read(path):
    return json.loads(path.read_bytes())


def pinned(path, digest):
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == digest, 'input does not match the recorded file digest')
    return raw


def canonical(sid):
    # Both original fields hold actual SIDs. Only translate alternate UUID spelling.
    # In particular a 64-hex native SID is an opaque ID, not a hash of a December UUID.
    require(isinstance(sid, str) and sid, 'missing actual SID')
    if len(sid) in (32,36):
        try:
            uuid = UUID(sid)
        except ValueError:
            return sid
        if sid.lower() in (str(uuid), uuid.hex):
            return uuid.hex
    return sid


def utc(seconds):
    return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat(timespec='microseconds')


def december():
    fit = LAB / 'workflow_queue_admission_fit'
    transfer = LAB / 'workflow_queue_transfer_review'
    restart = LAB / 'workflow_queue_sensor_restart/measured'
    dev = read(fit/'frozen.json')['development_input_sha256']
    archives = {split:(fit/'measured'/split, pins) for split,pins in dev.items()}
    archives['TEST'] = (fit/'measured/TEST', read(fit/'measured/result.json')['test_input_sha256'])
    for folder in ('measured','measured_qpc'):
        path = transfer/folder
        archives['Windows_'+folder] = (path, read(path/'result.json')['input_sha256'])
    archives['Windows_restart'] = (restart, read(restart/'result.json')['archive_sha256'])
    seen, seen_canonical = set(),set()
    first = float('inf')
    cohorts = {}
    for label, (folder,pins) in archives.items():
        ids, times = set(), []
        require({p.name for p in folder.glob('g*.json.gz')} == set(pins), 'archive roster differs')
        for name, digest in sorted(pins.items()):
            row = json.loads(gzip.decompress(pinned(folder/name, digest)))
            sids = row['sid'] if isinstance(row['sid'], list) else [row['sid']]
            for sid in sids:
                require(canonical(sid) not in seen_canonical, 'duplicate December session')
                seen_canonical.add(canonical(sid))
                seen.add(sid)
                ids.add(sid)
            bracket = row.get('utc_bracket_ns',row.get('bracket_utc_ns'))
            require(bracket and 0 < bracket[0] <= bracket[1], 'missing acquisition bracket')
            times.extend(bracket)
        start = min(times) / 1e9
        first = min(first,start)
        cohorts[label] = {'archives':len(pins), 'sessions':len(ids), 'utc_start':utc(start),
                          'utc_end':utc(max(times) / 1e9)}
    return cohorts,seen,first


def local_paths(options):
    """Local name pointers are not trust anchors. Verify each file against the pinned inventory."""
    manifest = {}
    public = read(COMMON)['annotation_artifacts']
    manifest['Common20'] = [(options.common20, public['normalized_phase_entries_sha256_raw'])]
    for name, directories, expected in [('R4',options.r4_dir,{1,3,4,7,9,10,11,13,15,16}),
                                        ('R3',options.r3_dir,{2,3,4,5})]:
        registered = {}
        for folder in directories:
            index = read(folder/'result.json')
            for row in index.get('rows',[index]):
                body = Path(row['normalized']['path'].replace('\\','/')).name
                i = int(body.split('-')[1])
                require(i not in registered and body == f'row-{i:02d}-normalized-phase-entries.json',
                        'ambiguous phase registration')
                registered[i] = (folder/body,row['normalized']['sha256_raw'])
        require(set(registered) == expected, 'incomplete adjudication roster')
        manifest[name] = [registered[i] for i in sorted(registered)]
    for row in read(H_CASES)['rows']:
        i = row['case']
        manifest[f'H{i}'] = [(options.h_dir/f'case-{i:02d}-normalized-phase-entries.json',
                               row['independent_phase_annotation_sha256_raw'])]
    return manifest


def november(files, work_sids, first_work):
    phases = Counter()
    known, all_ids, component_ids, reviewed_times, reviewed_horizons, hashes = set(),set(),set(),[],[],[]
    for path, digest in files:
        row = json.loads(pinned(path,digest))
        hashes.append(digest)
        for entity in row['entities']:
            identity = entity['entity']
            sid = identity['actual_server_session_id']
            all_ids.add(sid)
            for entry in entity['entries']:
                require(entry['entity'] == identity and entry['state'] in {f'q{i}' for i in range(6)},
                        'unbound normalized phase entry')
                lo,hi = entry['entry_bracket']
                require(0 < lo <= hi, 'invalid annotated phase bracket')
                phases[entry['state']] += 1
                known.add(sid)
                component_ids.add(entry['component_id'])
                reviewed_times.extend((lo,hi))
            if entity['entries']:
                horizon = entity['exclusive_end_or_horizon']
                require(horizon and horizon['reviewed'] and horizon['entity'] == identity,
                        'missing independently reviewed observation horizon')
                reviewed_horizons.append(horizon['occurrence_bracket'][1])
        successor = row.get('authenticated_HTTP_successor_unknown')
        if successor:
            all_ids.add(successor['actual_server_session_id'])
    require(reviewed_times and reviewed_horizons,'empty reviewed cohort')
    return {'normalized_files':len(files), 'normalized_sha256':sorted(hashes),
            'distinct_component_ids_in_entries':len(component_ids),
            'sid_with_known_entry':len(known), 'all_enumerated_sids':len(all_ids),
            'entry_counts':dict(sorted(phases.items())), 'entries':sum(phases.values()),
            'earliest_annotated_entry_utc':utc(min(reviewed_times)),
            'latest_reviewed_horizon_upper_utc':utc(max(reviewed_horizons)),
            'reviewed_end_before_first_work_component': max(reviewed_horizons) < first_work,
            'known_sid_exact_matches':len(known & work_sids),
            'known_sid_uuid_normalized_matches':len({canonical(s) for s in known} & {canonical(s) for s in work_sids}),
            'all_sid_uuid_normalized_matches':len({canonical(s) for s in all_ids} & {canonical(s) for s in work_sids})}


def observability():
    report = read(H_CASES)
    return {f"H{row['case']}": {
        'eligible_and_total_phase_ticks':{q:[v['true_phase_necessary_effect_supported'],
                                               v['known_scheduled_entity_ticks']]
                                           for q,v in row['per_state_original_tick_counts'].items()},
        'unknown_phase_ticks':row['unknown_phase_ticks'],
        'original_entity_tick_opportunities':row['all_original_entity_tick_opportunities']}
            for row in report['rows']}


def run(options):
    cohorts,sids,first = december()
    result = {'W_cohorts':cohorts, 'distinct_W_SIDs':len(sids),
              'W_archives':sum(x['archives'] for x in cohorts.values()),
              'H_observability_from_public_older_source_report':observability()}
    private = any((options.common20, options.r4_dir, options.r3_dir, options.h_dir))
    if private:
        require(all((options.common20, options.r4_dir, options.r3_dir, options.h_dir)),
                'supply all four local inputs for the private-side verification')
        sets = local_paths(options)
        result['prior_phase_sources'] = {name:november(files,sids,first) for name,files in sets.items()}
        result['Common20_and_R4_union'] = november(sets['Common20']+sets['R4'],sids,first)
    if options.save:
        require(private, 'private source records required to generate the full report')
        with REPORT.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write('\n')
    else:
        expected = read(REPORT)
        require(all(expected[k] == value for k,value in result.items()), 'source-overlap results differ')
    print(json.dumps({'checked':'public_and_private' if private else 'public_only',
                      'W_archives':result['W_archives'],'W_sessions':len(sids),
                      'verified_private_series':list(result.get('prior_phase_sources',{}))}))


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--common20',type=Path)
    parser.add_argument('--r4-dir',type=Path,action='append')
    parser.add_argument('--r3-dir',type=Path,action='append')
    parser.add_argument('--h-dir',type=Path)
    parser.add_argument('--save',action='store_true')
    run(parser.parse_args())
