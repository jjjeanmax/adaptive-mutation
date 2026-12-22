"""Passive correlation of returned fields with independently observed downstream use."""

from .evaluate import names, natural, require
from .task_assignment import valid_digest

RETURN_FIELDS = 'task_return_fields'
SECONDARY_RESULTS = 'task_secondary_results'
SECONDARY_INPUTS = frozenset((RETURN_FIELDS, SECONDARY_RESULTS))
SECONDARY_REASON = 'secondary_use_observed'


def parse_item(kind, item, cut):
    require(type(item) is dict and names([item.get('id')]) and natural(item.get('part'))
            and item['part'] in (1,2), 'invalid secondary transaction')
    ref = item['id'], item['part']
    if kind == RETURN_FIELDS:
        require(set(item)=={'id','part','returned_ns','key_digest','body_digest'}
                and natural(item['returned_ns']) and item['returned_ns']<=cut
                and all(valid_digest(item[k]) for k in ('key_digest','body_digest')),
                'invalid return record')
        return ref, (item['returned_ns'],item['key_digest'],item['body_digest'])
    require(set(item)=={'id','part','used_ns','query_digest','matches','stored_digest','object_id'}
            and natural(item['used_ns']) and item['used_ns']<=cut
            and all(item[k] is None or valid_digest(item[k]) for k in ('query_digest','stored_digest'))
            and (item['matches'] is None or names(item['matches']))
            and (item['object_id'] is None or names([item['object_id']])),
            'invalid downstream record')
    hits = None if item['matches'] is None else tuple(sorted(item['matches']))
    return ref, (item['used_ns'],item['query_digest'],hits,item['stored_digest'],item['object_id'])


def mechanism(returns, results, tx, start, done, opened, targeted):
    """Match the entire completed prefix. A key alone or a requested field proves no use."""
    expected = {(tx,i) for i in range(1,done+1)}
    if done not in (1,2) or not returns.keys()==results.keys()==expected:
        return []
    digests = {v for _,key,body in returns.values() for v in (key,body)}
    if len(digests)!=2*done:
        return []
    candidates = set()
    previous = start
    for i in range(1,done+1):
        returned, key, body = returns[tx,i]
        used, query, hits, stored, object_id = results[tx,i]
        if not previous<=returned<used:
            return []
        previous = used
        if query==key and hits and stored is object_id is None and opened is not None and opened<start:
            candidates.add('q3')
        elif stored==body and object_id and query is hits is None and targeted is not None and targeted<start:
            candidates.add('q5')
        else:
            return []
    return sorted(candidates)
