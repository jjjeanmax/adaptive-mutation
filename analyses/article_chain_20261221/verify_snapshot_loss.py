"""Exercise the WATCH decision function after removing individual receiver inputs.

Run from the Lab02 directory. This is diagnostic replay at the interface, not a
service failure test. No ground truth, timestamps or outcomes are remeasured.
"""
from collections import Counter
import json
from pathlib import Path
import sys

if __package__:
    from . import verify_handle_outcomes as h, verify_watch_outcomes as w
else:
    import verify_handle_outcomes as h
    import verify_watch_outcomes as w


lab = Path(__file__).resolve().parents[2] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(lab))
from workflow_phase_review.task_destination_events import events_only_baseline, reconcile


def check():
    _, _, rows = h.load(w.ROOT, w.INDEX)
    counts = Counter()
    for entry in rows('predictions'):
        arms = entry['results']
        options = arms['mechanism']['phases']
        h.require(len(options) == 2, 'expected a pair before attribution')
        place = 'local' if arms['kernel']['phases'] == ['q0'] else 'review'
        h.require(arms['kernel'] == events_only_baseline(options, place), 'kernel control changed')
        h.require(arms['dual'] == reconcile(options, arms['observed'], place), 'dual estimate changed')
        for name, snapshot, directory in [('missing_snapshot', None, place),
                                          ('no_kernel', arms['observed'], None),
                                          ('neither', None, None), ('malformed_snapshot', {}, place)]:
            answer = reconcile(options, snapshot, directory)
            h.require(answer['phases'] == options and answer['actionable'] is False,
                      'unexpected single or actionable answer')
            counts[name] += 1
    h.require(len(counts) == 4 and set(counts.values()) == {2048}, 'incomplete replay')
    return counts


if __name__ == '__main__':
    print(json.dumps(check(), sort_keys=True))
