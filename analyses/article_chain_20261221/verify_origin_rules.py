"""Retrospective ablation on sealed data. Only an issued ticket, a case and a lookup/write enter the rule."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys

from verify_origin_outcomes import ROOT, INDEX, require, store, report as outcomes


def best(cells):
    """Enumerate all nondominated answers on four fixed combinations, with a 5% exclusion cap."""
    counts = sum(cells.values(),Counter())
    require(len(cells)==4 and all(len(c)==2 for c in cells.values()),'expected four mixed groups')
    budget = {k:v//20 for k,v in counts.items()}
    correct = sum(max(c.values()) for c in cells.values())
    limit = 0
    rules = 0
    for choices in product(*[(None,*sorted(c)) for c in cells.values()]):
        bad = Counter()
        good = 0
        for c,answer in zip(cells.values(),choices):
            if answer is not None:
                good += c[answer]
                bad.update({k:v for k,v in c.items() if k!=answer})
        if all(v<=budget[k] for k,v in bad.items()):
            rules += 1
            limit = max(limit,good)
    return dict(cells=dict(cells),max_correct_unconstrained=correct,max_correct_under_caps=limit,
                feasible_nondominated_rules=rules,caps=budget,minimum_required={k:(4*v+4)//5 for k,v in counts.items()})


def report():
    outcomes()
    _,rows = store.load(ROOT,INDEX)
    calls = iter(rows('calls'))
    seal = json.loads((ROOT/'frozen.json').read_bytes())
    require(seal['pins']['predictions']==store.digest((ROOT/'predictions.jsonl').read_bytes()),
            'different forecast file')
    decisions = iter(rows('predictions'))
    operational = {}
    seen = set()
    for entry in calls:
        peer = entry['peer']
        r = entry['reply']
        if peer not in ('reader','consumer','ledger') or r.get('op')=='close':
            continue
        key = (r['session'],r['task'],r['version'])
        events = operational.setdefault(key,{})
        k = r.get('op')
        if k in ('issue','confirm','begin'):
            events[k] = entry
        if peer=='consumer' and r['part']==1:
            events['use'] = entry
        if k!='current':
            continue
        # The simple rule ignores child IDs, later pages and the store witness.
        issued,confirmed,begin,page = (events[s] for s in ('issue','confirm','begin','use'))
        local = issued['reply']['ticket'] is not None
        require(local != (confirmed['reply']['case_ref'] is not None),'unresolved order')
        use = 'lookup' if page['reply']['matches'] else 'storage'
        choice = 'q0' if local else ('q3' if use=='lookup' else 'q5')
        result = next(decisions)
        require(key==(result['session'],result['task'],result['version'])
                and page['reply']['operation']==r['operation']==result['operation']
                and result['part']==r['parts'] and result['order_ns']==issued['sent_ns']
                and result['start_ns']==begin['sent_ns']
                and max(x['arrived_ns'] for x in (issued,confirmed,page))<=entry['arrived_ns']<result['tick_ns']
                and result['tick_ns']<=result['issued_ns']<=result['received_ns']<=seal['frozen_ns'],
                'insufficient timing evidence')
        coordinate = (r['operation'],r['parts'])
        require(coordinate not in seen,'duplicate observation')
        seen.add(coordinate)
        events[r['parts']] = (choice,use,local,result)
    require(len(seen)==2048 and next(decisions,None) is None,'unaccounted observation')

    sinks = {r['operation']:r['actual'] for r in rows('outcomes')}
    output = {}
    for part in (1,2):
        groups = defaultdict(Counter)
        comparison = Counter()
        times = Counter()
        for event in operational.values():
            choice,use,local,row = event[part]
            actual = sinks[row['operation']]
            y = 'q0' if actual=='local' else 'q3' if use=='lookup' else 'q5'
            groups[('local' if local else 'review')+' '+use][y] += 1
            comparison['same_as_joined'] += row['results']['joined']['phases']==[choice]
            comparison['direct_matches_endpoint'] += choice==y
            comparison['direct_excludes_endpoint'] += choice!=y
            for arm in ('crossed','conflict'):
                # Only /8 receives perturbed frames. Keep the unperturbed ledger as reference.
                comparison[arm+'_equals_clean_choice'] += row['results'][arm]['phases']==[choice]
                comparison[arm+'_retains_clean_choice'] += choice in row['results'][arm]['phases']
            times[choice] += row['received_ns']-row['order_ns']<=250_000_000
        output[str(part)] = dict(batch_within_order_deadline_by_clean_choice=times,
                                 comparison=comparison,endpoint=best(groups))
    return dict(index=INDEX,cuts=output,scope='Four route/use cells. Retrospective. No independent phase labels.')


if __name__=='__main__':
    data = report()
    if sys.argv[1:]==['--verify']:
        require(data==json.loads(Path(__file__).with_name('origin_rules.json').read_bytes()),'changed rules')
        print('Reproduced causal order/use comparator and exact four-cell endpoint ceilings.')
    else:
        print(json.dumps(data,indent=2,sort_keys=True))
