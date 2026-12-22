"""Bounds for one specific future outcome on the archived EVE receiver trials."""
import argparse
import json
from pathlib import Path

if __package__:
    from .verify_receiver_rules import h, w, limit
else:
    from verify_receiver_rules import h, w, limit


def bounds(source):
    rows = source.reconcile(*h.load(source.ROOT, source.INDEX))[0]
    # The receiver observer and the plan were already reconciled for each cut.
    # Grouping by both actual past locations gives an oracle access even if a
    # measurement would be missing in operation. Future location is only a target.
    def table(history):
        cells = [(t == 'local', h.PHASE[k], tuple(v == 'local' for v in locs[:-1]) if history
                  else (locs[-2] == 'local',), locs[-1] == 'local', None) for t, k, *locs in rows]
        result = limit(cells, True)
        for group in result['counts']:
            group['prior_locations_local'] = list(group.pop('previous_local'))
        return result

    return dict(index=source.INDEX, n=len(rows), last=table(False), history=table(True))


def report():
    return dict(handle=bounds(h), watch=bounds(w),
                scope='Retrospective deterministic rules on original order, service use and observed '
                      'locations. Target is final placement with no interventions. No incident labels.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report()
    if args.verify:
        saved = json.loads(Path(__file__).with_name('receiver_forecast.json').read_bytes(),
                           object_pairs_hook=h.unique)
        h.require(h.same(result, saved), 'receiver forecast limits differ')
        print('OK 2048 final placements')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
