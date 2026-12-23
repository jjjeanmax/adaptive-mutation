"""Passive projection of a verified approval49 answer. No rule may use trace metadata."""
from hashlib import sha256
import json

ARMS = {'phase','ledger_phase'}
CONTROLS = {'observable','ledger_direct','static'}
ALL = ['q0','q1','q2','q3','q4','q5']


def digest(value):
    return sha256((json.dumps(value,separators=(',',':'),sort_keys=True,allow_nan=False)
                   +'\n').encode()).hexdigest()


def require(ok):
    if not ok:
        raise ValueError('inconsistent observation, scope or clock')


def project(scope,issued,records,packet,domain,revision):
    """Call after validating the archive. Accept only the three redacted prefixes."""
    require(issued['identity']==scope and len(records)==3 and type(domain) is str and domain)
    require(len(revision)==64 and all(k in '0123456789abcdef' for k in revision))
    answer = issued['answer']
    policy = answer['policy']
    require(policy in ARMS|CONTROLS)
    has = policy in ARMS
    tick,stamp=issued['tick'],issued['issued']
    require(type(tick) is type(stamp) is int and tick<=stamp)
    evidence = []
    end = 0
    for row,peer in zip(records,('source','service','recorder'),strict=True):
        msg = row['reply']
        require(row['peer']==peer and msg['identity']==scope and row['ticket']==msg['ticket'])
        require(type(row['sent']) is type(row['arrived']) is int
                and end<=row['sent']<=row['arrived']<tick)
        end=row['arrived']
        if has:
            evidence.append(dict(source=peer,ticket=row['ticket'],available_ns=end,
                                 observation_digest=digest(msg['answer'])))
    require(set(records[0]['reply']['answer'])=={'grant'})
    require(len({r['ticket'] for r in records})==3)
    if has:
        evidence.append(dict(source='movements',ticket=records[2]['ticket'],available_ns=end,
                             observation_digest=digest(packet['movements'])))
        if policy=='ledger_phase':
            evidence.append(dict(source='history',ticket=records[2]['ticket'],available_ns=end,
                                 observation_digest=digest(packet['history'])))
    require(type(answer['valid']) is bool)
    phases=answer['phases']
    require(type(phases) is list and phases and phases==[q for q in ALL if q in phases])
    require(has or (phases==ALL and answer['mechanism'] is None))
    _,item,reserve = [r['reply']['answer'] for r in records]
    # The canonical original frame did not include coordinator-side "issued".
    answer_id=digest(dict(identity=scope,tick=tick,answer=answer))
    return dict(schema='approval49/1',answer_id=answer_id, identity=dict(scope),
                operation_version=item['version'],estimator_manifest=revision if has else None,
                has_phase_estimate=has, phases=list(phases) if has else None,
                valid_input=answer['valid'], reason=answer['reason'], evidence_ids=evidence,
                reserve_conflict=(item['target']!=reserve['box']) if has else None,
                policy=policy, clock=domain, issued_utc=None, tick_ns=tick, issued_ns=stamp,
                transport_deadline_ns=records[0]['sent']+250_000_000 if has else None,
                task_valid_until_ns=None, resource_version=None, automatic_action_authorized=False)


def diagnostic_phases(record,clock,scope,received,use):
    # This is a conservative reporting cutoff. No lifetime claim about the task.
    if (not record['has_phase_estimate'] or not record['valid_input']
            or clock!=record['clock'] or scope!=record['identity']
            or type(received) is not int or type(use) is not int
            or not record['issued_ns']<=received<=use<record['transport_deadline_ns']):
        return list(ALL)
    return list(record['phases'])
