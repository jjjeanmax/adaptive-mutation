"""Paired sensitivity to a stale admission. No joint intervention or causal outcome."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import verify_use_boundary as records
import verify_assignment_policy as policies
from verify_goals import PINS, require


HERE = Path(__file__).parent
PINS_FILE = 'use_boundary.json'


def compare():
    expected = json.loads((HERE/PINS_FILE).read_bytes())
    require(records.recount() == expected, 'boundary audit changed')
    raw = {name:(records.ROOT/name).read_bytes() for name in expected['pins']}
    require({k:sha256(v).hexdigest() for k,v in raw.items()} == expected['pins'], 'input digest changed')
    data = {Path(k).stem:[json.loads(line) for line in v.splitlines()] for k,v in raw.items()
            if k.endswith('.jsonl')}
    labels = records.evaluate(json.loads(raw['clock.json']),**data)
    menus = list(policies.decisions())
    outcomes = defaultdict(lambda:defaultdict(lambda:Counter(
        same=0,change_after_end=0,change_for_routine=0,hold_instead_of_change=0,other_change=0)))
    runs = Counter()
    for ref,packet,second in zip(labels,data['ticks'],data['repeat'],strict=True):
        reference = ('q0' if ref['role']=='routine' else
                     'q3' if ref['resource']=='directory' else 'q5')
        initial = packet['results']['direct']['owner_phase']
        repeat = second['result']['owner_phase']
        current = repeat if second['admitted'] else None
        # The comparator is a defined rule. It has no evidence of prevented harm.
        active = not ref['finished']
        group = ('active_' if active else 'ended_')+reference
        runs[group] += 1
        for menu in menus:
            def act(state):
                return menu[state][0] if state else 'a0'
            target = act(reference) if active else 'a0'
            choices = dict(static='a0',observations=menu[None][0],initial=act(initial),
                           repeat=act(repeat),boundary=act(current))
            for method,action in choices.items():
                if action == target:
                    tag = 'same'
                elif not active:
                    tag = 'change_after_end'
                elif reference=='q0':
                    tag = 'change_for_routine'
                elif action=='a0':
                    tag = 'hold_instead_of_change'
                else:
                    tag = 'other_change'
                for label in ('all',group,ref['mode']):
                    outcomes[label][method][tag] += 1
    total = sum(runs.values())*len(menus)
    require(total==77952 and all(sum(v.values())==total for v in outcomes['all'].values()),
            'different decision denominators')
    return dict(boundary_pins=expected['pins'],selection_zip=PINS['main_eps0'],seed=0,
                template=policies.TABLE.TEMPLATE_VERSION,operations=runs,snapshots=len(menus),
                combinations=total,comparison=outcomes,
                scope='Unrelated sessions crossed after collection. Scripted purpose. No effect or SLA endpoints.')


if __name__=='__main__':
    data = compare()
    if sys.argv[1:]==['--verify']:
        require(json.loads((HERE/'boundary_policy.json').read_bytes())==data,'sensitivity comparison changed')
        print('Decision sensitivity to the use boundary reproduced')
    else:
        print(json.dumps(data,sort_keys=True,indent=2))
