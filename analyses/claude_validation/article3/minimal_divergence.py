"""Minimal reproducible example for message 01 (Codex -> Claude), item 2.

Question: with the same history and the same available actions, can the direct
rule and the rule with the phase estimate choose different actions?

Answer shown here by calling the audited functions read-only (no stand, no
network, nothing is written):

  input A  - the estimator returns one mechanism  -> both rules choose the same action;
  input B  - the same instruction mismatch, the same history, the same actions,
             but the service record is one the estimator does not classify
             (a list request that comes from the internal zone, not from the edge)
             -> the rule with the phase keeps the configuration (a0),
                the direct rule changes it.

Evidence kind: code reading and a computed model. It is NOT a measurement and
says nothing about any outcome at a recipient: a different decision is not a
prevented goal.

Usage (from this directory):
    python -B minimal_divergence.py            # prints both inputs and decisions
    python -B minimal_divergence.py --json     # the same as one JSON document
Exit status 0 means that the behaviour described above was reproduced.
"""
import argparse
import json
import sys

sys.dont_write_bytecode = True

import identity as I  # noqa: E402  (builders and the read-only loader of the audited code)


def decide(run, monitor, operation_control, recs, seed=0):
    answer = monitor.estimate(I.WHO, recs, I.TICK)
    state, keep, facts, _ = monitor.check_inputs(I.WHO, recs, I.TICK)
    phase = run.estimate(I.WHO, ('phase', seed, recs), I.TICK)
    direct = run.estimate(I.WHO, ('observable', seed, recs), I.TICK)
    return dict(
        matching_of_instruction_and_cell=state,
        history_facts=facts,
        estimator=dict(valid=answer['valid'], phases=answer['phases'], mechanism=answer['mechanism'],
                       reason=answer.get('reason')),
        rule_with_phase=dict(selected=phase['selected'], valid=phase['valid']),
        direct_rule=dict(selected=direct['selected'], valid=direct['valid']),
        direct_function_alone=operation_control.direct(recs, I.TICK),
    )


def build():
    run, monitor, operation_control = I.load_audited()
    # Shared part: instruction differs from the open cell, receipt copy agrees with the cell,
    # history "used e, advertised s", no refresh record.  Actions available to both rules: a0, aE, aS.
    shared = dict(grant='other', box='same', history='es', refresh=())
    # A: list request from the edge zone -> the estimator classifies it as q1.
    service_a = I.service_record('edge', 'store', ('items',), False, ('entry',), None, 'none')
    # B: the same list request, but its source lies in the internal zone -> no mechanism is assigned.
    service_b = I.service_record('local', 'store', ('items',), False, ('entry',), None, 'none')
    out = {}
    for name, service in (('A_estimator_answers', service_a), ('B_estimator_abstains', service_b)):
        recs = I.records(service=service, **shared)
        out[name] = dict(input=dict(shared, refresh=list(shared['refresh']),
                                    service_request=service['request'], service_reply=service['reply'],
                                    secondary=service['secondary']),
                         decisions=decide(run, monitor, operation_control, recs))
    a, b = out['A_estimator_answers']['decisions'], out['B_estimator_abstains']['decisions']
    out['reproduced'] = bool(
        a['estimator']['valid'] and a['rule_with_phase']['selected'] == a['direct_rule']['selected'] != 'a0'
        and not b['estimator']['valid'] and b['rule_with_phase']['selected'] == 'a0'
        and b['direct_rule']['selected'] != 'a0')
    out['evidence_kind'] = 'code reading and computed model; no measurement'
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--json', action='store_true')
    args = p.parse_args(argv)
    out = build()
    if args.json:
        json.dump(out, sys.stdout, ensure_ascii=False, indent=1, sort_keys=True)
        sys.stdout.write('\n')
    else:
        for name in ('A_estimator_answers', 'B_estimator_abstains'):
            d = out[name]
            print(name)
            print('  request  ', json.dumps(d['input']['service_request'], sort_keys=True))
            print('  reply    ', json.dumps(d['input']['service_reply'], sort_keys=True))
            print('  matching ', d['decisions']['matching_of_instruction_and_cell'],
                  '| history', d['decisions']['history_facts'])
            print('  estimator', json.dumps(d['decisions']['estimator'], sort_keys=True))
            print('  rule with phase ->', d['decisions']['rule_with_phase']['selected'],
                  '| direct rule ->', d['decisions']['direct_rule']['selected'])
        print('reproduced:', out['reproduced'])
    return 0 if out['reproduced'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
