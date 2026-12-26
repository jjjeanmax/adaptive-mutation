"""Exercise the estimator's pure comparison on the frozen public projections.

This program cannot supply a task authorization or decision-time observation.
It does not call the stream reader or produce a phase prediction.
"""
import json

import cargo191 as src
import observe191  # load the same experiment modules as the reader
from phase_request_composition import Variant, compare, variant_ok


def released(event):
    return Variant(event['vers'], frozenset(src.indexed_composition(event)))


def projected(row):
    digest, doc = src.manifest(row['name'], row['revision'])
    if digest != row['manifest_sha256'] or doc['package']['name'] != row['name']:
        raise ValueError('inconsistent manifest')
    return Variant(doc['package']['version'], frozenset(src.composition(doc)))


def check():
    events = {f'{name}_{role}':event for name in src.PINS
              for role, event in src.observations(name)}
    table = src.records()
    src.summary(table)
    results = {}
    for row in table:
        event = events[row['id']]
        release = released(event)
        reference = projected(row)
        if not (variant_ok(release) and variant_ok(reference)
                and event['pubtime'] == row['published_at']
                and (release.edition == reference.edition) == row['version_match']
                and (release.parts == reference.parts) == row['composition_match']):
            raise ValueError('inconsistent projection')
        results[row['id']] = compare({reference}, release)
    # This October reference cannot be used for decisions in August.
    reference, = [projected(r) for r in src.merge_checks() if r['stage']=='after']
    pair = [released(events['append-only-vec_' + k]) for k in ('incident','repeat')]
    return dict(by_time_of_commit=results,
                same_version_and_size=len({(v.edition,len(v.parts)) for v in pair})==1,
                fixed_october_reference=[compare({reference}, v) for v in pair])


if __name__ == '__main__':
    print(json.dumps(check(), indent=2, sort_keys=True))
