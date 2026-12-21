"""Recount prior permissions and service completions without the trial schedule or observer."""
from collections import Counter
import json
from hashlib import sha256
import sys
from verify_scope_renewal import HERE, LAB, check

ROOT = LAB / 'eve_early_measured'


def recount():
    pins = json.loads((ROOT/'summary.json').read_bytes())['pins']

    def read(label):
        raw = (ROOT/(label+'.jsonl')).read_bytes()
        check(sha256(raw).hexdigest() == pins[label])
        return [json.loads(s) for s in raw.splitlines()]

    outcomes = {}
    finished = {}
    for channel, ledger in [('calls','journal'), ('grants','mandates')]:
        for record, peer in zip(read(channel),read(ledger),strict=True):
            check(record['reply'] == peer)
            if peer['op'] == 'review' or (peer['op'] == 'read' and peer['parts'] == 3):
                key = tuple(peer[k] for k in ('session','task','version','operation'))
                target = outcomes if peer['op'] == 'review' else finished
                check(key not in target)
                target[key] = record

    check(len(finished) == 320 and outcomes.keys() == finished.keys())
    previous = {}
    totals = Counter()
    seen = set()
    for msg in read('ticks'):
        main = msg['decisions']['reviewed']
        strict = msg['decisions']['strict']
        key = (main['binding'][1],main['task_id'],msg['version'],main['operation_binding']['operation_id'])
        check(key in outcomes and strict['task_id'] == key[1] and strict['binding'][1] == key[0]
              and strict['operation_binding']['operation_id'] == key[-1])
        if msg['step'] == 0:
            check(key not in previous and main['phases'] == strict['phases'] == ['q0'])
            previous[key] = msg['tick_ns']
            continue
        check(key in previous and key not in seen and msg['step'] == 1)
        seen.add(key)
        check(outcomes[key]['arrived_ns'] <= msg['available_ns'] < msg['tick_ns'])
        ended = finished[key]['arrived_ns'] < msg['tick_ns']
        check(ended or finished[key]['sent_ns'] > msg['received_ns'])
        authorized = outcomes[key]['reply']['revoked'] is False
        active = authorized and not ended
        totals['active_with_permission'] += int(active)
        totals['ended_with_permission'] += int(ended and authorized)
        totals['withdrawn'] += int(not authorized)
        for arm, answer in [('reviewed',main), ('strict',strict)]:
            routine = answer['phases'] == ['q0']
            if routine:
                check(answer['valid_until_ns'] > msg['received_ns'])
            totals[arm+'_stale'] += int(ended and routine)
            totals[arm+'_after_revocation'] += int(not authorized and routine)
            totals[arm+'_active_confirmed'] += int(active and routine)
            totals[arm+'_active_unconfirmed'] += int(active and not routine)
            totals[arm+'_reported_withdrawal'] += int(not authorized and answer.get('mandate_status') == 'revoked_mandate')
            totals[arm+'_masked_by_mismatch'] += int(not authorized and answer['reason'] == 'operation_mismatch')
    check(len(seen) == len(previous) == 320)
    return dict(totals)


if __name__ == '__main__':
    result = recount()
    if sys.argv[1:] == ['--verify']:
        check(result == json.loads((HERE/'early_end.json').read_bytes()))
        print('early completion recount matches')
    else:
        print(json.dumps(result, sort_keys=True, indent=2))
