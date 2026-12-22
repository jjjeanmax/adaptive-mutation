"""Laboratory design: owner and requester independently shuffle opaque identifiers."""
from itertools import product
from random import Random
from uuid import UUID

KINDS = ('items', 'access', 'find', 'channel', 'retain')
CASES = ('clean', 'lost_order', 'single_order', 'single_launch', 'joint_order',
         'joint_launch', 'shared', 'delegated', 'no_launch', 'changed_use',
         'shared_change', 'wrong_ticket', 'common_fault',
         'cross_00', 'cross_01', 'cross_10', 'cross_11')
N = 2 * len(CASES) * 100


def uid(rng):
    return UUID(int=rng.getrandbits(128), version=4).hex


def grants(seed):
    rng = Random(seed)
    for _ in range(N // 2):
        session, task, box = (uid(rng) for _ in range(3))
        slots = [uid(rng) for _ in range(4)]
        allowed = sorted(rng.sample(slots, 2))
        for _ in range(2):
            ids = [uid(rng), uid(rng)]
            yield dict(identity=dict(session=session, task=task, operation=uid(rng)),
                       box=box, ids=ids, approved=rng.choice(ids), slots=slots, allowed=allowed)


def workload(seed):
    rng = Random(seed)
    states = list(product(KINDS, (False, True)))
    groups = list(product(CASES, states, states))
    rng.shuffle(groups)
    for case, before, after in groups:
        for kind, duplicate in (before, after):
            yield dict(case=case, kind=kind, duplicate=duplicate)


def launch(order, program):
    allowed = order['approved']
    alternate, = set(order['ids']) - {allowed}
    other = program['duplicate']
    if program['case'] in ('shared', 'shared_change'):
        other = False
    if program['case'].startswith('cross_'):
        other = program['case'][-2] == '1'
    if program['case'] == 'delegated':
        other = True
    return alternate if other else allowed


def dispatch(order, program):
    # The observer never receives the case, kind, destination of the later
    # effect, or the selected job parameters from the control plane.
    chosen = launch(order, program)
    alt, = set(order['ids']) - {order['approved']}
    other, = set(order['ids']) - {chosen}
    case = program['case']
    escrow = alt if case == 'joint_order' else order['approved']
    attested = other if case in ('joint_launch', 'single_launch', 'common_fault') else chosen
    return dict(job=dict(kind=program['kind'], ids=order['ids'], box=order['box'], chosen=chosen),
                noise=case, evidence=dict(escrow=escrow, sent=attested if case != 'no_launch' else None))


def slots(order, program, final):
    duplicate = program['duplicate']
    if not final and program['case'] in ('changed_use', 'shared_change'):
        # A late change of purpose independent of the approved participant list.
        duplicate = False
    if not final and program['case'].startswith('cross_'):
        duplicate = program['case'][-1] == '1'
    own = order['allowed']
    external = sorted(set(order['slots']) - set(own))
    return sorted([own[0], external[0]]) if duplicate else own[:]


def origin_view(order, dispatch, observed, reservation):
    # Workload-specific corruption happens before the estimator sees its input.
    case = dispatch['noise']
    alt, = set(order['ids']) - {order['approved']}
    other, = set(order['ids']) - {observed['queue']}
    grant = alt if case in ('joint_order', 'single_order') else order['approved']
    present = reservation['slots']
    if case in ('wrong_ticket', 'common_fault'):
        present = sorted([order['allowed'][0], min(set(order['slots']) - set(order['allowed']))]) if present == order['allowed'] else order['allowed']
    return dict(approved=None if case == 'lost_order' else grant,
                escrow=dispatch['evidence']['escrow'], sent=dispatch['evidence']['sent'],
                queue=None if case == 'no_launch' else other if case in ('joint_launch','common_fault') else observed['queue'],
                allowed=order['allowed'], present=present, registered=reservation['box'],
                box=order['box'], target=observed['box'], service=observed['service'])
