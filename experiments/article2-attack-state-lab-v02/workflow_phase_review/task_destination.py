"""Passive receiver observation for the explicitly scoped destination experiment.

The catalogue is configuration of this two-directory fixture. Never emit a
controller permission or infer incident membership from a production pathname.
"""
from .evaluate import natural
from .relation import PHASES
from .task_assignment import verified
from .task_support import support_blocks


def observe(pair, registered, opened, audit, proof, *, max_age_ns, require_agreement=False):
    """Match two observations of an open object to a live, single operation.

    pair is the decision from the observer without purpose claims. The trusted
    interface passes its own worker observation and two time-stamped receiver
    messages. The decision is only about the observed instant.
    """
    def result(options, reason):
        return dict(phases=list(options), reason=reason, actionable=False)

    bad = result(PHASES, 'unverified_mechanism')
    try:
        tick = pair['tick_ns']
        options = pair['phases']
        cut = pair['service_cut_ns']
        assignment = pair['operation_binding']
        if not (verified(pair) and natural(cut) and natural(max_age_ns)
                and max_age_ns > 0 and cut == pair['snapshot_ns'] and cut < tick < cut + max_age_ns
                and pair['lineage_status'] == 'unresolved' and pair['service_status'] == 'matched'
                and pair['work_evidence_used'] is True and pair['queue_status'] == 'complete_census'
                and len(options) == 2 and options[0] == 'q0' and options[1] in PHASES[1:]):
            return bad
        if opened is None or audit is None:
            return result(options, 'unobserved_object')
        messages = [opened, audit, proof]
        a, b, p = [m['reply'] for m in messages]
        if not (opened['peer'] == 'sink' and audit['peer'] == 'handle_audit' and proof['peer'] == 'worker'
                and (a['op'], b['op'], p['op']) == ('open','audit','page')
                and all(natural(m['sent_ns']) and natural(m['arrived_ns'])
                        and assignment['asof_ns'] <= m['sent_ns'] <= m['arrived_ns'] <= cut
                        and tick < m['arrived_ns'] + max_age_ns for m in messages)
                and opened['arrived_ns'] <= audit['sent_ns'] and audit['arrived_ns'] <= proof['sent_ns']):
            return result(options, 'unavailable_or_stale')
        if not (all(r['session'] == pair['binding'][1] and r['task'] == pair['task_id']
                    and r['operation'] == assignment['operation_id']
                    and type(r['version']) is int and r['version'] == assignment['operation_version']
                    and r['root'] == p['root'] for r in (a, b, p))
                and isinstance(p['root'],str) and p['root']
                and all(isinstance(r['nonce'],str) and r['nonce'] for r in (a,b,p))
                and len({a['nonce'],b['nonce'],p['nonce']}) == 3
                and all(natural(a[k]) and natural(b[k]) and a[k] == b[k] for k in ('dev','ino'))
                and a['ino'] > 0 and b['directory'] in ('local','review')):
            return result(options, 'unbound_object')
        choice = [options[0 if b['directory'] == 'local' else 1]]
        if require_agreement:
            if not (registered['tick_ns'] == tick and registered['operation_binding'] == assignment
                    and registered['binding'] == pair['binding'] and registered['task_id'] == pair['task_id']
                    and registered['service_cut_ns'] == cut and registered['phases'] == choice
                    and registered['valid_until_ns'] > tick and not support_blocks(registered)):
                return result(options, 'no_consensus')
        return result(choice, 'observed_object' if not require_agreement else 'agreed_object')
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return bad
