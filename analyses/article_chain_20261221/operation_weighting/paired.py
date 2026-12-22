"""Passive replay of a neighbour association fault. No live event or attack generation."""
from collections import Counter, defaultdict
from hashlib import sha256
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from verify_origin_outcomes import INDEX, ROOT, require, store, report as reconcile


def recover(coordinate, page, order, confirmation, mechanism):
    """Reconstruct without consuming the two derived joins or any reference label."""
    if page is None or order is None or confirmation is None:
        return None
    expected = coordinate[:3]
    key, edge = page
    if key != coordinate:
        return None
    for r in (order, confirmation):
        if (r['session'], r['task'], r['version']) != expected:
            return None
        if (r['root'], r['job']) != edge[:2]:
            return None
    if (order['index'],order['slot']) != (confirmation['index'],confirmation['slot']):
        return None
    if edge[2] != confirmation['process']:
        return None
    ordinary = order['ticket'] is not None
    active = confirmation['case_ref'] is not None
    if ordinary == active:
        return None
    return 'q0' if ordinary else mechanism


def evidence(packets, grid):
    """The verifier may inspect emissions only after a worker page has arrived."""
    observations = []
    issues, starts, anchors, opens, latest = {}, {}, {}, {}, {}
    peers, first_tasks, seen = {}, {}, set()
    audit = {}
    before = 0
    ticks = iter(grid)
    for packet in packets:
        r = packet['reply']
        sent, arrived = packet['sent_ns'], packet['arrived_ns']
        require(before <= sent <= arrived and r['nonce'] not in seen, 'invalid packet ordering')
        seen.add(r['nonce'])
        before = arrived
        if 'version' not in r:
            continue
        key = (r['session'], r['task'], r['version'])
        peer, action = packet['peer'], r.get('op')
        if (peer, action) == ('ledger','issue'):
            issues[key] = r
            partner = (r['session'], r['version'])
            if partner in first_tasks:
                first = first_tasks.pop(partner)
                peers[first], peers[key] = key, first
            else:
                first_tasks[partner] = key
        elif (peer, action) == ('worker','launch'):
            starts[key] = r
        elif (peer, action) == ('ledger','confirm'):
            anchors[key] = r
        elif (peer, action) == ('reader','begin'):
            opens[key] = r['operation']
        elif (peer, action) == ('worker','page'):
            latest[key] = r
        elif peer == 'audit':
            audit = r
        elif (peer, action) == ('reader','current'):
            tick = next(ticks)
            require(arrived < tick and r['parts'] in (1, 2), 'future observation')
            other = peers[key]
            require(key != other and (key[0],key[2]) == (other[0],other[2]), 'not a simultaneous task')
            require(opens[key] == r['operation'] and opens[other] != opens[key], 'wrong operation')
            require(all(r[f] == audit[f] for f in ('session','task','operation','version'))
                    and r['parts'] == audit['part'], 'audit mismatch')
            mechanism = 'q3' if audit['found_ids'] is not None else 'q5'
            require((audit['write_id'] is None) == (mechanism == 'q3'), 'inconsistent audit')
            def links(owner):
                i, s, c = issues[owner], starts[owner], anchors[owner]
                require(i['root']==s['root']==c['root'] and i['job']==s['job']==c['job']
                        and s['process']==c['process'], 'broken source')
                require((i['ticket'] is None) != (c['case_ref'] is None), 'ambiguous register')
                return (s['root'], s['job'], s['process']), i['ticket'] is not None

            local, routine = links(key)
            adjacent, adjacent_routine = links(other)
            require(local[0]!=adjacent[0], 'same root')
            raw = latest[key]
            page_key = tuple(raw[f] for f in ('session','task','version','operation','part'))
            page_edge = tuple(raw[f] for f in ('root','job','process'))
            expected = (*key,r['operation'],r['parts'])
            require(page_key == expected and page_edge == local, 'broken binding at source')
            cases = {}
            for mode in ('clean','dispatch_only','both','both_no_page','both_and_page',
                         'both_no_order','both_foreign_order','common_origin_error','false_mandate'):
                misjoined = mode not in ('clean','false_mandate')
                dispatch = adjacent if misjoined else local
                runtime = local if not misjoined or mode=='dispatch_only' else adjacent
                mandate = adjacent_routine if misjoined else routine
                # Nearby processes may share the same content. Verify subject, not just digest.
                witness = (page_key, page_edge)
                if mode == 'both_no_page':
                    witness = None
                if mode in ('both_and_page','common_origin_error'):
                    witness = (page_key, adjacent)
                order, confirmation = issues[key], anchors[key]
                if mode=='both_no_order':
                    order = None
                if mode in ('both_foreign_order','common_origin_error'):
                    order, confirmation = issues[other], anchors[other]
                if mode=='common_origin_error':
                    # The error also affects the raw coordinate on both journal rows.
                    order = dict(order,task=key[1])
                    confirmation = dict(confirmation,task=key[1])
                if mode=='false_mandate':
                    # Same execution. Only the original mandate is wrong.
                    mandate = not routine
                    order = dict(order,ticket='test' if mandate else None)
                    confirmation = dict(confirmation,case_ref=None if mandate else 'test')
                merged = ('q0' if mandate else mechanism) if dispatch==runtime else None
                checked = merged if witness == (expected,dispatch) else None
                rebuilt = recover(expected,witness,order,confirmation,mechanism)
                cases[mode] = merged, checked, rebuilt
            observations.append((expected, tick, cases))
    require(not first_tasks and next(ticks,None) is None and len(observations)==2048, 'incomplete observations')
    return observations


def measure():
    public, rows = store.load(ROOT, INDEX)
    index = json.loads((ROOT/'index.json').read_bytes())
    require(sha256((ROOT/'frozen.json').read_bytes()).hexdigest()==index['frozen.json'], 'seal mismatch')
    seal = json.loads((ROOT/'frozen.json').read_bytes())
    for name in ('predictions', 'calls'):
        require(sha256((ROOT/(name+'.jsonl')).read_bytes()).hexdigest()==seal['pins'][name],
                'seal mismatch')
    calls, archived = rows('calls'), rows('predictions')
    require(len(calls)==19968, 'incomplete stream')
    predictions = evidence(calls, (p['tick_ns'] for p in archived))
    # Open the simulated mandates and final usage only after prediction.
    require(reconcile()['operations']==1024, 'incomplete source journals')
    routes = rows('orders')
    require(sha256((ROOT/'orders.jsonl').read_bytes()).hexdigest()==public['orders_sha256'],
            'different order plan')
    mechanism = {}
    for item in rows('consumer_final'):
        p = 'q3' if item['query_key'] is not None else 'q5'
        require(mechanism.setdefault(item['operation'],p)==p, 'changed use')
    require(len(mechanism)==1024, 'incomplete reference')
    results = {str(c):defaultdict(lambda:defaultdict(Counter)) for c in (1,2)}
    for (key,tick,cases), original in zip(predictions,archived,strict=True):
        require(key == tuple(original[f] for f in ('session','task','version','operation','part'))
                and tick==original['tick_ns'], 'different grid')
        session = public['jobs'][original['index']]
        require(session['session']==key[0] and session['tasks'].index(key[1])+2*(key[2]-1)==original['slot'],
                'different manifest')
        route = routes[original['index']]['route'][original['slot']]
        true = 'q0' if route=='local' else mechanism[key[3]]
        require(original['results']['joined']['phases']==[cases['clean'][0]], 'baseline differs')
        for mode, answers in cases.items():
            for alg, value in zip(('two_links','bound_to_page','raw_pair'), answers,strict=True):
                cell = results[str(key[4])][mode][alg]
                cell['total'] += 1
                cell['correct'] += int(value == true)
                cell['wrong'] += int(value is not None and value != true)
                cell['ambiguous'] += int(value is None)
                cell['missed_routine'] += int(value not in (None,'q0') and true=='q0')
                cell['missed_exercise'] += int(value=='q0' and true!='q0')
    return dict(archive=INDEX, by_part=results, calls=len(calls), operations=len(mechanism))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    data = measure()
    if parser.parse_args().verify:
        require(data==json.loads((HERE/'paired.json').read_bytes()), 'changed results')
        print('ORIGIN page check verified against all 2048 observation points')
    else:
        print(json.dumps(data, sort_keys=True, indent=2))
