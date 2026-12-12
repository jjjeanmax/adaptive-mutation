"""Join registered ticks to delivered Linux FD samples and optional independent truth."""
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path
import re

from . import dataset as datasets

CODES = ('A', 'B')
MAX_SAMPLE_AGE_NS = 18_000_000
BOUNDS = {'TRAIN': range(0, 12), 'CALIBRATION': range(12, 20),
          'POLICY': range(20, 32), 'TEST': range(32, 52)}


def require(condition, reason):
    if not condition:
        raise datasets.DatasetContractError(reason)


def _ns(value):
    return type(value) is int and value >= 0


def _read(path, expected=None):
    raw = path.read_bytes()
    digest = sha256(raw).hexdigest()
    require(expected is None or digest == expected, f'{path.name} digest mismatch')
    return json.loads(raw), digest


def _sessions(items):
    require(isinstance(items, list) and len(items) == 8, 'expected eight enrolled sessions')
    rows = {r['sid']: r for r in items}
    require(len(rows) == len(items) and all(type(k) is str and re.fullmatch('[a-f0-9]{32}', k) for k in rows),
            'session registration missing or repeated')
    return rows


def _registration(root):
    reg, digest = _read(root / 'registration.json')
    require(reg.get('profile') == 'W5-linux-process-fd-position-v2', 'unregistered observer profile')
    require(type(reg['run_id']) is str and reg['run_id'] and reg['clock'] == 'CLOCK_MONOTONIC'
            and type(reg['boot']) is str and reg['boot'], 'study clock and identity required')
    for name in ('protocol.json', 'collect_fd.py', 'positions.py'):
        expected = sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
        require(reg['code_sha256'][name] == expected, 'source/protocol implementation pin mismatch')
    require(reg['protocol_sha256'] == reg['code_sha256']['protocol.json'] and _ns(reg['registered_ns']),
            'prospective registration required')
    groups = {r['group']: r for r in reg['groups'] if r['split'] in BOUNDS}
    require(len(groups) == 52 and sum(r['split'] in BOUNDS for r in reg['groups']) == 52,
            'expected complete group registry')
    seen = set()
    for split, expected in BOUNDS.items():
        for i in expected:
            require(i in groups and groups[i]['split'] == split, 'frozen partition mismatch')
            sessions = _sessions(groups[i]['sessions'])
            require(not (seen & sessions.keys()), 'session repeated across study')
            seen.update(sessions)
            for entry in sessions.values():
                require(entry['tick_offsets_ns'] == list(range(15_000_000, 315_000_001, 15_000_000)),
                        'registered tick schedule changed')
    return reg, digest, groups


def _bind_group(row, reg, i, split):
    require(row['group'] == i and row['split'] == split and row['run_id'] == reg['run_id'],
            'group/run/split binding mismatch')


def _bind_stream(row, reg, i, split):
    _bind_group(row, reg, i, split)
    require(row['clock'] == reg['clock'] and row['boot'] == reg['boot'],
            'clock or boot mismatch')
    lo, hi = row['started_ns'], row['finished_ns']
    require(_ns(lo) and _ns(hi) and lo < hi, 'invalid group lifetime')
    return lo, hi


def _intervals(target, code, bounds):
    items = target['truth'][code]
    require(type(items) is list, 'truth intervals must be a list')
    for entry in items:
        require(type(entry) is list and len(entry) == 4, 'four boundary coordinates required')
        s0, s1, e0, e1 = entry
        for a, b in ((s0, s1), (e0, e1)):
            require(a is None and b is None or _ns(a) and _ns(b) and bounds[0] <= a <= b <= bounds[1],
                    'invalid measured boundary interval')
        require(s0 is None or e1 is None or s0 <= e1, 'impossible lifecycle order')
    return items


def _label(intervals, ns, roster_complete):
    unknown = not roster_complete
    for s0, s1, e0, e1 in intervals:
        if s1 is not None and e0 is not None and s1 <= ns < e0:
            return 1
        if (s0 is None or ns >= s0) and (e1 is None or ns < e1):
            unknown = True
    return None if unknown else 0


def _samples(session, bounds):
    rows = session['samples']
    require(type(rows) is list, 'sample series missing')
    last = -1
    for sample in rows:
        lo, received = sample['lower_ns'], sample['received_ns']
        require(_ns(lo) and _ns(received) and bounds[0] <= lo <= received <= bounds[1]
                and lo >= last and received > last, 'invalid sample chronology')
        require(type(sample['ok']) is bool, 'explicit sample health required')
        if sample['ok']:
            require(all(_ns(sample[k]) for k in ('a', 'b', 'a_progress', 'b_progress'))
                    and sample['a_progress'] <= sample['a'] and sample['b_progress'] <= sample['b'],
                    'invalid descriptor or progressed descriptor count')
        else:
            require(all(sample[k] is None for k in ('a','b','a_progress','b_progress')), 'failed sample contains counts')
        last = received
    return rows, [s['received_ns'] for s in rows]


def _check_boundaries(folder, sid, target, manifest, bounds):
    """Reconcile the worker result with files fsynced at actual body entry and return."""
    name = f'{sid}.lifecycle.jsonl'
    raw = (folder / name).read_bytes()
    require(sha256(raw).hexdigest() == manifest['files'][name], 'lifecycle digest mismatch')
    markers = {code: [] for code in CODES}
    for line in raw.splitlines():
        marker_sid, code, kind, pair = json.loads(line)
        require(marker_sid == sid and code in CODES and kind in ('BEGIN', 'END'),
                'lifecycle event binding mismatch')
        markers[code].append((kind, pair))
    for code in CODES:
        expected = []
        iv = _intervals(target, code, bounds)
        for s0, s1, e0, e1 in iv:
            if s0 is not None:
                expected.append(('BEGIN', [s0, s1]))
            if e0 is not None:
                expected.append(('END', [e0, e1]))
        require(markers[code] == expected, 'lifecycle/worker boundary mismatch')
        require(target['operations'][code] == len(iv) * 3, 'completed operation count mismatch')


def _rows(reg, component, split, spec, obs, target, bounds):
    sid, pid, start, origin = obs['sid'], obs['pid'], obs['pid_start'], obs['origin_ns']
    require(type(pid) is int and pid > 0 and _ns(start) and _ns(origin), 'invalid process binding')
    expected = [origin + off for off in spec['tick_offsets_ns']]
    require(obs['ticks'] == expected and bounds[0] <= origin and expected[-1] <= bounds[1],
            'session differs from registered decision grid')
    samples, received = _samples(obs, bounds)
    intervals = {}
    if target is not None:
        require(set(target['truth']) == set(CODES) and type(target['roster_complete']) is bool,
                'task roster and completeness required')
        intervals = {c: _intervals(target, c, bounds) for c in CODES}
    identity = {'source_family': 'owned_linux_fd_position', 'initiating_entity_id': f'{reg["boot"]}/{pid}/{start}',
                'parent_server_session_id': sid, 'session_epoch_id': f'{reg["run_id"]}/{sid}',
                'target_scope_id': 'enrolled-fixture-dir-and-file', 'experiment_run_id': reg['run_id'],
                'reference_clock_id': f'{reg["boot"]}/CLOCK_MONOTONIC'}
    names = datasets.FD_SCHEMA['feature_names']
    for tick in expected:
        idx = bisect_left(received, tick) - 1
        sample = samples[idx] if idx >= 0 else None
        gap = None
        if sample is None:
            gap = 'no_received_sample'
        elif not sample['ok']:
            gap = 'descriptor_sample_failed'
        elif tick - sample['received_ns'] > MAX_SAMPLE_AGE_NS:
            gap = 'stale_sample'
        counts = (None,) * 4 if gap else tuple(sample[k] for k in ('a','b','a_progress','b_progress'))
        labels = {c: None if target is None else _label(intervals[c], tick, target['roster_complete'])
                  for c in CODES}
        yield {'tick_id': f'{component}/{sid}/{tick}', 'reference_epoch': tick / 1e9,
               'identity': identity, 'component_id': component, 'dependency_group_id': component,
               'split': split, 'source_family': identity['source_family'], 'X': dict(zip(names, counts)),
               'availability': {n: gap is None for n in names}, 'Y': labels,
               'm_GT': {c: v is not None for c, v in labels.items()}, 'source_eligible': gap is None,
               'source_gaps': [gap] if gap else [], 'security_context': {}}


def read_partition(root, split, *, with_truth=False):
    """Source-only mode opens neither the private roster nor a ground-truth stream."""
    root = Path(root)
    require(split in BOUNDS and type(with_truth) is bool, 'unknown split or label mode')
    reg, reg_hash, groups = _registration(root)
    result, spans, files = [], {}, {}
    absent = {c: [] for c in CODES}
    previous_end = -1
    for i in BOUNDS[split]:
        name = f'g{i:03d}'
        folder = root / name
        manifest, manifest_hash = _read(folder / 'manifest.json')
        _bind_group(manifest, reg, i, split)
        source, src_hash = _read(folder / 'source.json', manifest['files']['source.json'])
        bounds = _bind_stream(source, reg, i, split)
        require(bounds[0] > max(previous_end, reg['registered_ns']), 'group order/registration violation')
        previous_end = bounds[1]
        obs = _sessions(source['sessions'])
        spec = _sessions(groups[i]['sessions'])
        require(obs.keys() == spec.keys(), 'source roster mismatch')
        require(len({(v['pid'],v['pid_start']) for v in obs.values()}) == len(obs),
                'process binding reused across sessions')
        targets = {}
        pins = {'manifest': manifest_hash, 'source': src_hash}
        if with_truth:
            truth, truth_hash = _read(folder / 'truth.json', manifest['files']['truth.json'])
            require(_bind_stream(truth, reg, i, split) == bounds, 'truth/group lifetime mismatch')
            targets = _sessions(truth['sessions'])
            require(targets.keys() == spec.keys(), 'truth roster mismatch')
            pins['truth'] = truth_hash
        for sid in spec:
            if with_truth:
                _check_boundaries(folder, sid, targets[sid], manifest, bounds)
            result.extend(_rows(reg, name, split, spec[sid], obs[sid], targets.get(sid), bounds))
            if with_truth and targets[sid]['roster_complete']:
                for code in CODES:
                    if not targets[sid]['truth'][code]:
                        absent[code].append(f'{name}/{sid}')
        spans[name] = [v / 1e9 for v in bounds]
        files[name] = pins
    provenance = {'run_id': reg['run_id'], 'registration_sha256': reg_hash, 'files': files,
                    'admission_sha256': sha256(Path(__file__).read_bytes()).hexdigest(),
                    'component_reference_intervals': spans, 'truth_stream_opened': with_truth}
    if with_truth:
        provenance['absent_sessions_by_code'] = absent
    return result, provenance


def load_partition(root, split, *, with_truth=False):
    return datasets.build_owned_linux_fd_dataset(root, split, with_truth=with_truth)
