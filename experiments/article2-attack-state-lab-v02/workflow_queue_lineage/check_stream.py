"""Replay the continuous adapter against all external W-Q3 decisions from the live study."""
import gzip
import json
from pathlib import Path

from .stream import DecisionStream, PERIOD_NS


def verify(root, stream_type=DecisionStream, mode='q3'):
    session_count = 0
    pair_count = 0
    for path in sorted(root.glob('g*.json.gz')):
        with gzip.open(path, 'rt', encoding='utf-8') as stream:
            data = json.load(stream)
        for actor, sid in enumerate(data['sid']):
            actual = []
            # The capture stores all event times relative to the same enrollment clock.
            service = stream_type(sid, data['epoch'][actor], 'archive-clock', 0, actual.append)
            for _, owner, revision, source, receipt, _, items in data['reads']:
                if owner == actor:
                    service.ingest({'type': 'snapshot', 'binding': service.binding, 'revision': revision,
                                    'source_ns': source, 'complete': True, 'items': items}, receipt)
            expected = [(tick, {'A': a, 'B': b}, basis)
                        for _, owner, captured_mode, tick, _, a, b, basis in data['events']
                        if owner == actor and captured_mode == mode]
            if len(expected) != 150:
                raise ValueError(f'{path.name}: incomplete capture')
            service.advance(expected[-1][0])
            if [(r['tick_ns'], r['point'], r['basis']) for r in actual] != expected:
                raise ValueError(f'{path.name}: output mismatch for session {actor}')
            pair_count += len(expected)
            session_count += 1
            service.advance(301 * PERIOD_NS)
            if len(actual) != 301 or actual[-1]['basis'] != dict.fromkeys('AB', 'stale_snapshot'):
                raise ValueError('source loss interrupted scheduled output')
    if session_count != 24:
        raise ValueError('missing registered sessions')
    return {'session_count': session_count, 'captured_pairs_reproduced': pair_count,
            'replay_points_and_reasons_match': True, 'last_synthetic_tick_after_input_ended': 301}


if __name__ == '__main__':
    print(json.dumps(verify(Path(__file__).with_name('measured'))))
