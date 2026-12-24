"""Recount published Jaeger links without the estimator or a timing model."""
from collections import defaultdict


def _overlap(intervals):
    """Count members of non-singleton components of intersecting intervals."""
    finish = None
    size = total = 0
    for a, b in sorted(intervals):
        if a >= b:
            continue
        if finish is None or a >= finish:
            size, finish = 1, b
        else:
            # At the first intersection both members become non-isolated.
            total += 2 if size == 1 else 1
            size += 1
            finish = max(finish, b)
    return total


def verify(traces):
    """Count edges and siblings per trace, using the published reference type."""
    result = dict(traces=0, test=0, spans=0, eligible=0, actual_sync=0,
                  actual_async=0, earlier=0, parent_ties=0, later=0,
                  repeated=0, overlap=0)
    for trace in traces:
        spans = trace['spans']
        if any(tag['key'] == 'crisp.op_kind' and tag['value'] == 'test'
               for child in spans for tag in child.get('tags', ())):
            result['test'] += 1
            continue
        result['traces'] += 1
        result['spans'] += len(spans)
        local = defaultdict(list)
        for node in spans:
            if node['traceID'] == trace['traceID'] and node['spanID']:
                local[node['spanID']].append(node)
        unique = {key: nodes[0] for key, nodes in local.items() if len(nodes) == 1}
        siblings = defaultdict(list)
        for cid, child in unique.items():
            links = {(r['traceID'], r['spanID'], r['refType'])
                     for r in child.get('references', ())}
            if len(links) != 1:
                continue
            tid, pid, kind = links.pop()
            if (tid != trace['traceID'] or pid not in unique or cid == pid
                    or kind not in ('CHILD_OF', 'FOLLOWS_FROM')):
                continue
            result['eligible'] += 1
            start = child['startTime']
            end = start + child['duration']
            service = trace['processes'][child['processID']]['serviceName']
            siblings[pid, service, child['operationName']].append((start, end))
            if kind == 'FOLLOWS_FROM':
                result['actual_async'] += 1
                continue
            result['actual_sync'] += 1
            parent = unique[pid]
            remaining = parent['startTime'] + parent['duration'] - end
            result['earlier' if remaining > 0 else
                   'later' if remaining < 0 else 'parent_ties'] += 1
        for intervals in siblings.values():
            if len(intervals) > 1:
                result['repeated'] += len(intervals)
                result['overlap'] += _overlap(intervals)
    return result
