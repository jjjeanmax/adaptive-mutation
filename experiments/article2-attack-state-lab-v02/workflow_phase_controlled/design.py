"""Fixed enrollment, observation adapter and caller-side readback codebook."""
from hashlib import sha256
import json
from pathlib import Path
import random

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
PROTOCOL = json.loads((HERE/'protocol.json').read_bytes())
ARMS = tuple(PROTOCOL['arms'])
MS = 1_000_000
TICKS = PROTOCOL['ticks_per_session']
RESOURCES = ('shelf', 'index', 'indicator', 'shelf', 'mailbox', 'sample')
MECHANISM = {'index':'external_surface_inventory', 'indicator':'access_attempt_recorded',
             'shelf':'post_compromise_inventory_scope', 'mailbox':'cross_zone_session_verified',
             'sample':'collection_object_in_goal_registry'}
EXPECTED = {'index':['blue','green','red'], 'indicator':['allowed']*3, 'shelf':['east','north','west'],
            'mailbox':['accepted']*3, 'sample':['base','next','last']}


def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def digest(obj):
    return sha256(canonical(obj)).hexdigest()


def schedule():
    rows = []
    for kind, resource in enumerate(RESOURCES):
        for repeat in range(PROTOCOL['repetitions_per_kind']):
            name = 'sample' if kind==0 and repeat%2 else resource
            rows.append(('routine' if kind==0 else 'exercise', name))
    random.Random(PROTOCOL['seed']).shuffle(rows)
    return rows


def reference(record):
    """Classify actual response independently of the observer's route and queue telemetry."""
    data = record['contents']
    if record['ticket'] == 'routine' and data in (EXPECTED['shelf'],EXPECTED['sample']):
        return 'q0'
    if record['ticket'] == 'exercise':
        by_response = [('index','q1'),('indicator','q2'),('shelf','q3'),('mailbox','q4'),('sample','q5')]
        for resource, phase in by_response:
            if data == EXPECTED[resource]:
                return phase
    return None


def observations(arm, card, task, foreign):
    """Convert a physical dispatcher acceptance to the allowed scoped observer statements."""
    category, destination = card['ticket'], card['destination']
    if arm == 'incorrect_record':
        category = 'exercise'
        destination = 'index' if destination=='indicator' else 'indicator'
    if category == 'routine':
        return [] if arm=='withhold' else [('benign_exclusive_task',None)]
    out = [('incident_exclusive_task',None)]
    if arm=='withhold' or card['slots']!=1:
        return out
    out.append(('mechanism_inventory_complete',None))
    token = foreign if arm=='foreign_token' else task
    out.append((MECHANISM[destination],token if destination in ('shelf','sample') else None))
    return out
