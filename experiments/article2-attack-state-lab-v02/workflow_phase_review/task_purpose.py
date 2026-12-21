"""Early use-of-data evidence for one operation. Never use as an incident label."""
from .evaluate import natural, require
from .relation import PHASES

IDS = ('session', 'task', 'operation', 'resource', 'consumer', 'ticket')
USE = {'count': 'tally', 'buffer': 'retain'}
METHODS = ('declaration', 'allocation', 'agreement')


def _valid_window(sent, arrived, tick, ttl):
    return natural(sent) and natural(arrived) and sent <= arrived < tick < sent + ttl


def _result(value, reason, expiry=None):
    return dict(use=value, reason=reason, valid_until_ns=expiry if value else None)


def estimate(request, reservation, probe, *, challenge, start, admitted, asked, available, tick, ttl):
    """The trusted transport binds request and declaration to this consumer and ticket.
    The separate metadata reader is challenged for one specific work item.
    Missing/foreign observations have no positive meaning.
    """
    require(isinstance(request, dict) and request.keys() == set(IDS)
            and all(type(v) is str and v.strip() for v in request.values())
            and request['resource'] in ('directory', 'file') and natural(tick)
            and natural(ttl) and ttl > 0, 'invalid registered task')
    declaration = _result(None, 'missing_reservation')
    allocation = _result(None, 'missing_probe')
    live = _valid_window(start, admitted, tick, ttl)
    if not live:
        declaration = _result(None, 'inactive_enrollment')
    elif reservation is not None:
        if (isinstance(reservation, dict) and reservation.keys() == {'consumer', 'ticket', 'stream'}
                and all(reservation[k] == request[k] for k in ('consumer', 'ticket'))
                and isinstance(reservation['stream'], str) and reservation['stream'] in USE):
            declaration = _result(USE[reservation['stream']], 'reserved', start + ttl)
        else:
            declaration = _result(None, 'wrong_reservation')
    if not live or not _valid_window(asked, available, tick, ttl) or asked < admitted:
        allocation = _result(None, 'inactive_probe')
    elif probe is not None:
        if (isinstance(probe, dict) and probe.keys() == {*IDS, 'allocated', 'challenge', 'local_ns', 'seq'}
                and all(probe[k] == request[k] for k in IDS)
                and isinstance(challenge, str) and challenge and probe['challenge'] == challenge
                and type(probe['allocated']) is bool):
            allocation = _result('retain' if probe['allocated'] else 'tally',
                                 'allocation_heuristic', min(start, asked) + ttl)
        else:
            allocation = _result(None, 'wrong_probe')
    if None in (declaration['use'], allocation['use']):
        agreement = _result(None, 'incomplete')
    elif declaration['use'] != allocation['use']:
        agreement = _result(None, 'contradiction')
    else:
        agreement = _result(declaration['use'], 'consistent',
                            min(declaration['valid_until_ns'], allocation['valid_until_ns']))
    return dict(request=dict(request), tick_ns=tick, methods=dict(declaration=declaration,
                allocation=allocation, agreement=agreement), phases=list(PHASES),
                incident_context='unverified', automatic_defender_action_authorized=False)


def adjacent(current, neighbor):
    """Compare two fresh allocation observations within one known group.

    Both estimates must have been calculated at the same tick from registered
    inputs. Do not copy the other job's declaration or identity.
    """
    own = current['methods']
    if neighbor is None:
        return dict(own['declaration'])
    first, other = current['request'], neighbor['request']
    if (neighbor['tick_ns'] != current['tick_ns']
            or any(first[k] != other[k] for k in ('session', 'resource'))
            or any(first[k] == other[k] for k in ('task', 'operation', 'ticket', 'consumer'))):
        return _result(None, 'invalid_group')
    a = own['allocation']
    b = neighbor['methods']['allocation']
    if None in (a['use'], b['use']):
        return dict(own['declaration'])
    if a['use'] == b['use'] == 'retain':
        return _result(None, 'shared_allocation')
    result = own['declaration'] if a['use'] == b['use'] else a
    if result['use'] is None:
        return dict(result)
    return _result(result['use'], 'paired_' + result['reason'],
                   min(result['valid_until_ns'], a['valid_until_ns'], b['valid_until_ns']))


def permits_test_part(decision, request, method, received, deadline, now):
    """Fixture release only. The allocation heuristic alone cannot permit a read."""
    if method not in ('declaration', 'agreement', 'adjacent') or decision['request'] != request:
        return False
    result = decision['methods'].get(method)
    if result is None:
        return False
    return (result['use'] == 'tally' and natural(received) and natural(deadline) and natural(now)
            and decision['tick_ns'] <= received < deadline and received <= now < result['valid_until_ns'])
