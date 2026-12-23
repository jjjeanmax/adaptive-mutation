"""Lines of the audited code that the documents of article 3 cite (evidence kind: code reading).

The program does not run the audited code. It reads the source files as text,
finds each cited fragment and stores the file, the line numbers and the text of
the line, so that a citation 'file:line' in README.md and CLAIMS.md can be
checked mechanically and a later change of the source is noticed by the test.

Usage (from the article directory):
    python -B crosscheck/code_lines.py            # print the citations
    python -B crosscheck/code_lines.py --write    # also writes crosscheck/code_lines.json
    python -B crosscheck/code_lines.py --root <repository>
"""
import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))          # analyses/claude_validation
from common import paths  # noqa: E402

# key: (file under closed_loop, fragment, expected number of lines with the fragment, what it shows)
CITATIONS = {
    'budget_spent_is_always_zero': (
        'estimate.py', 'version=row[\'version\'],spent=0,remaining=1,age_ns=when-initial[\'sent\'])', 1,
        'authorize passes spent=0 and remaining=1 to the admission check on every call'),
    'budget_check': (
        'admission.py', "if row['spent'] >= CHANGE_BUDGET:", 1,
        'the only place where the change budget is compared; with spent=0 it never holds'),
    'budget_value': ('admission.py', 'CHANGE_BUDGET = 1', 1, 'declared budget of changes'),
    'fixture_apply_once': (
        'fixture.py', "check(action in ('a0','aS','aE') and not self.applied)", 1,
        'the service refuses a second apply for the same task'),
    'fixture_four_slots': (
        'fixture.py', 'check(slot==self.slot+1 and self.applied and 1<=slot<=4)', 1,
        'pilot client: slots 1-4 only, a fifth slot is rejected'),
    'client_four_slots': (
        'reservation/client.py',
        'fixture.check(type(slot) is int and slot == self.slot + 1 and self.applied and 1 <= slot <= 4)', 1,
        'client of reservation and contrast26: slots 1-4 only'),
    'pilot1_apply_call': ('collect.py', "request(calls,peers,'service','apply',who,action=entry['action'],", 1,
                          'coordinator of pilot 1 calls apply once per task'),
    'pilot1_slots': ('collect.py', 'for slot in range(1,5):', 1, 'coordinator of pilot 1 runs four slots'),
    'pilot2_apply_call': ('run_contrast.py', "request(calls,peers,'service','apply',who,action=entry['action'],", 1,
                          'coordinator of pilot 2 calls apply once per task'),
    'pilot2_slots': ('run_contrast.py', 'for slot in range(1,5):', 1, 'coordinator of pilot 2 runs four slots'),
    'reservation_apply_call': (
        'reservation/run.py', "request(calls,peers,'service','apply',who,action=entry['action'],version=1)", 1,
        'coordinator of reservation calls apply once per task'),
    'reservation_slots': ('reservation/run.py', 'for slot in range(1,5):', 1,
                          'coordinator of reservation runs four slots'),
    'contrast26_reuses_reservation_loop': (
        'contrast26/run.py',
        'collect = isolated(original.collect, N=layout.N, estimate=estimate, view=view, action=action)', 1,
        'contrast26 runs the collection loop of reservation/run.py with its own estimate'),
    'contrast26_direct_rule_call': (
        'contrast26/run.py', 'selected = operation_control.direct(records, tick)', 1,
        'the direct rule is called after the input check, outside the try block'),
    'contrast26_phase_call': (
        'contrast26/run.py', 'selected = monitor.action(policy, who, records, tick, result, seed)', 1,
        'the rule with the phase: monitor.estimate, then monitor.action'),
    'direct_rule_state': (
        'operation_control.py', 'if grant is None or target != box or grant == target:', 1,
        'direct rule keeps the configuration unless the instruction differs from the open cell'),
    'direct_rule_channel': (
        'operation_control.py', "if observed['request']['fields'] == ['channel']:", 1,
        'direct rule: feature c, the request asks for the field channel'),
    'direct_rule_stored': (
        'operation_control.py', "stored = bool(parts and parts[1]['stored_digest'] is not None)", 1,
        'direct rule: feature d, the secondary record carries a stored copy'),
    'linked_reads_only_q0_and_dependency': (
        'reservation/monitor.py',
        "if policy=='static' or not answer['valid'] or 'q0' in answer['phases']:", 1,
        'linked reads the phases only through the test q0 in phases'),
    'linked_action': (
        'reservation/monitor.py', "return {'e':'aE','s':'aS',None:'a0'}[answer['dependency']]", 1,
        'linked then chooses by the dependency forecast; the mechanism label is not read'),
    'plan_kinds_contrast26': (
        'contrast26/layout.py', "KINDS = ('items', 'access', 'find', 'channel', 'retain')", 1,
        'the plan of contrast26 knows five kinds of operation'),
    'plan_kinds_reservation': (
        'reservation/layout.py', "KINDS = ('items', 'access', 'find', 'channel', 'retain')", 1,
        'the plan of reservation knows the same five kinds'),
    'service_record_by_kind': (
        'fixture.py', 'def service_record(op,kind):', 1,
        'the service record is built from the kind alone, so the plan can produce five classes of record'),
    'seed_type_check': (
        'choice.py', 'if type(seed) is not int or type(facts) is not str or facts not in FACTS:', 1,
        'only the rule with the phase reads the seed; a value that is not an int raises ValueError'),
}


def closed_loop(root=None):
    if root is None:
        return paths.CLOSED_LOOP
    return Path(root) / paths.CLOSED_LOOP.relative_to(paths.REPO_ROOT)


def available(root=None):
    return (closed_loop(root) / 'estimate.py').is_file()


def find(base, name, fragment):
    text = (base / name).read_text(encoding='utf-8').splitlines()
    return [(n, line.strip()) for n, line in enumerate(text, 1) if fragment in line]


def build(root=None):
    base = closed_loop(root)
    out = {}
    for key, (name, fragment, expected, shows) in CITATIONS.items():
        hits = find(base, name, fragment)
        out[key] = dict(file='closed_loop/' + name, lines=[n for n, _ in hits], text=[t for _, t in hits],
                        expected_lines=expected, found_as_expected=len(hits) == expected, shows=shows)
    return dict(evidence_kind='code reading; the audited code is read as text and not executed',
                citations=out, all_found=all(row['found_as_expected'] for row in out.values()))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--root', default=None, help='repository root (default: the one that contains this file)')
    p.add_argument('--write', action='store_true', help='write code_lines.json next to this file')
    args = p.parse_args(argv)
    result = build(args.root)
    if args.write:
        with open(HERE / 'code_lines.json', 'w', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(result, indent=1, sort_keys=True, ensure_ascii=False) + '\n')
    for key, row in result['citations'].items():
        print('%-38s %s:%s' % (key, row['file'], ','.join(map(str, row['lines']))))
    print('all found', result['all_found'])
    return result


if __name__ == '__main__':
    sys.exit(0 if main()['all_found'] else 1)
