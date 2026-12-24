"""Reproduce the accounting checks in message 10 using local Git objects.

Run with Python -B -I -S. No stand, network, live measurements or file output.
Only the pinned archive scorer and the three stored-journal test classes are
used. Replace the tests' file I/O with in-memory logs. Check saved report
fields directly instead of starting the command-line writer in a test.
"""
import ast
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import io
import json
import sys
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
from types import ModuleType, SimpleNamespace
import unittest


ROOT = Path(__file__).resolve().parents[2]
REV = 'e3befb6dcc7153bec93e9fd3600b317227542717'
FIX = 'ef1fc85b365710eb39a2e8fa834b7a34492de880'
FIXED = __name__ == '__main__' and sys.argv[1:] == ['--reply14']
if FIXED:
    REV = FIX
PARENT = '1e4e4fbcf07d868e224a9972d38f6b44cb29d3b5'
BASE = 'analyses/claude_validation/common/'
STAND = BASE + 'stand/'
CONTROL = 'controls_run_v33/controls-3500'
CO = 'coordinator.jsonl'


def require(condition, label):
    if not condition:
        raise ValueError(label)


def git(*args):
    return subprocess.check_output(['git', '--no-lazy-fetch', *args], cwd=ROOT)


def source(path, expected):
    data = git('show', REV + ':' + BASE + path).replace(b'\r\n', b'\n')
    require(sha256(data).hexdigest() == expected, path)
    return ast.parse(data, filename=path)


def archive():
    raw = git('archive', '--format=tar', REV + ':' + STAND.rstrip('/'),
              'controls_run_v3', 'controls_run_v32', 'controls_run_v33')
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        files = {m.name: tar.extractfile(m).read().replace(b'\r\n', b'\n')
                 for m in tar if m.isfile() and m.name.endswith(('evaluation.json', '.jsonl'))}
    pin = sha256(b''.join(k.encode()+b'\0'+files[k] for k in sorted(files))).hexdigest()
    require(pin == '895569356eff470bd4802124d8c8967e650586b408e5d29e7ab1de7e5c46cd5d', 'archive')
    return files


def load(files, folder):
    return {k.split('/')[-1]: [json.loads(row) for row in data.splitlines()]
            for k, data in files.items() if k.startswith(str(folder) + '/journals/')}


def scorer():
    # Supply declarations as literals. Never load the stand implementation.
    constants = source('stand/stand_common_v3.py',
                       '867969088373574272fac7572bcb4210ddb63af35603e366c92f66c1f4507f46')
    code = source('stand/evaluate_v3.py',
                  '23b5cffa8635e6e21796d40cf1322363d5279749bb9a37dcfa698e359eae9b4a' if FIXED else
                  '17438501a7753a1fd42321d24e530d960727e96af90f0d334964af55f58ac749')
    names = {node.attr for node in ast.walk(code) if isinstance(node, ast.Attribute)
             and isinstance(node.value, ast.Name) and node.value.id == 'sc'}
    mod = ModuleType('offline_v41')
    mod.__file__ = 'evaluate_v3.py'
    mod.sc = SimpleNamespace(**{node.targets[0].id: ast.literal_eval(node.value)
                               for node in constants.body if isinstance(node, ast.Assign)
                               and isinstance(node.targets[0], ast.Name) and node.targets[0].id in names})
    # Exclude __main__, path changes, stand imports and all filesystem readers.
    code.body = [node for node in code.body if not isinstance(node, ast.If)
                 and not (isinstance(node, ast.Import) and node.names[0].name == 'stand_common_v3')
                 and not (isinstance(node, ast.FunctionDef) and node.name in ('main', 'load_dir', '_rel', 'evaluate_dir'))]
    exec(compile(code, mod.__file__, 'exec'), vars(mod))
    return mod


def compare_archives(files, evaluator):
    paths = sorted(k for k in files if k.endswith('/evaluation.json'))
    changed = git('diff', '--name-only', PARENT, REV, '--', STAND+'controls_run_v3*')
    require(sorted(changed.decode().splitlines()) == sorted(STAND + k for k in paths), 'journal changes')
    journals = pairs = 0
    for path in paths:
        old = json.loads(git('show', PARENT + ':' + STAND + path))
        saved = json.loads(files[path])
        require({k for k in old.keys() | saved.keys() if old.get(k) != saved.get(k)} == {'prefix'}, path)
        logs = load(files, path.rsplit('/', 1)[0])
        actual = evaluator.evaluate_journals(logs)
        require(all(saved[k] == v for k, v in actual.items()), path)
        journals += len(logs)
        pairs += len(actual['pairs'])
    require((len(paths), journals, pairs) == (10, 182, 59), 'archive census')
    print('Saved reports matched:', len(paths), 'archives,', journals, 'journals,', pairs, 'pairs')


def table_checks(files, evaluator):
    tests = source('tests/test_stand_controls_v3.py',
                   '97a7d1348a9f1b98980733d456320144cbdd8a998ba53dd9dc8dfef1db3867e4' if FIXED else
                   '897a500c0f6dbf52ddea4534501332b55c4c52b22a296dabb99db8ec2f9294d1')
    classes = {n.name: n for n in tests.body if isinstance(n, ast.ClassDef)}
    helper = classes['Registration35']
    helper.body = [f for f in helper.body if isinstance(f, ast.FunctionDef) and f.name == 'move_after']
    kinds = next(n for n in tests.body if isinstance(n, ast.FunctionDef) and n.name == 'kinds')
    tests.body = [kinds, helper, classes['_StoredV33'], classes['Prefix38'], classes['Prefix40']]
    cases = [('Prefix38', 8), ('Prefix40', 34)]
    if FIXED:
        tests.body.append(classes['Prefix46'])
        cases.append(('Prefix46', 3))
    # The archive census above replaces the two is_file checks and the one
    # temporary-directory CLI comparison. Leave all numerical assertions intact.
    for cls in tests.body:
        for fn in cls.body:
            if isinstance(fn, ast.FunctionDef) and fn.name in (
                    'setUp', 'test_stored_run_and_its_recount', 'test_journals_before_33_have_no_confirmed_boundary'):
                for block in (fn, *(n for n in fn.body if isinstance(n, ast.For))):
                    block.body = [n for n in block.body if not isinstance(n, ast.With)
                                  and not (isinstance(n, ast.If) and '.is_file()' in ast.unparse(n.test))]
    evaluator.load_dir = lambda folder: (load(files, folder), None)
    scope = dict(E=evaluator, STAND=PurePosixPath('.'), json=json, unittest=unittest)
    exec(compile(tests, 'offline_prefix_tests', 'exec'), scope)
    for case, n in cases:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(scope[case])
        result = unittest.TextTestRunner().run(suite)
        require(result.wasSuccessful() and not result.skipped and result.testsRun == n, case)


def check_links(files, evaluator):
    logs = load(files, CONTROL)
    blocks = {r['control']: r['block'] for r in logs[CO] if r['event'] == 'declare_block'}
    original = evaluator.evaluate_journals(deepcopy(logs))
    c3 = next(r for r in original['prefix']['blocks'] if r['control'] == 'C3')
    unchecked = Counter(r['kind'] for r in c3['links_not_checked_without_boundary'])
    require(unchecked == {'open_confirmation': 2, 'acknowledgement': 13}, 'original C3')
    print('C3 original unverified links to C2:', dict(unchecked))

    # Check meter IDs against service answers without using the scorer's totals.
    meter, = [v for k, v in logs.items() if k.startswith('meter-')]
    service, = [v for k, v in logs.items() if k.startswith('service-')]
    ok = [r for r in meter if r['event'] in ('request', 'request_outside_window') and r['status'] == 'ok']
    counts = Counter(r['request_id'] for r in service if r['event'] == 'answer')
    require(len(ok) == len({r['request_id'] for r in ok}) == 503
            and all(counts[r['request_id']] == 1 for r in ok), 'service count')
    print('Original unique confirmations:', len(ok), '/', len(ok))

    # The two client tasks each have a separate opening on the coordinator.
    # Compare removing the sent row with removing its confirmation. Both are
    # inside the same closed C2 block. Only the recipient boundary is missing.
    opens = [r for r in logs[CO] if r['event'] == 'open_sent' and r['block'] == blocks['C2']]
    require(len(opens) == 2, 'C2 openings')
    for sent in opens:
        variants = [('open_sent', False), ('open_confirmed', False), ('open_confirmed', True)]
        if FIXED:
            variants.append((None, True))
        for kind, wrong_digest in variants:
            copy = deepcopy(logs)
            co = copy[CO]
            removed = None
            if kind:
                row, = [r for r in co if r['event'] == kind and r['task'] == sent['task']]
                removed = row['seq']
                co.remove(row)
            if wrong_digest:
                # Even if the missing confirmation is treated as unknown, the
                # surviving sent digest can be compared with its declaration.
                declared, = [r for r in co if r['event'] == 'declare' and r['task'] == sent['task']]
                outgoing, = [r for r in co if r['event'] == 'open_sent' and r['task'] == sent['task']]
                require(outgoing['message_sha256'] == declared['open_message_sha256'], 'original opening')
                outgoing['message_sha256'] = 'a' * 64
                require(outgoing['message_sha256'] != declared['open_message_sha256'], 'different opening')
            for i, record in enumerate(co, 1):
                record['seq'] = i
            result = evaluator.evaluate_journals(copy)
            strict = result['integrity']
            current = {r['control']: r for r in result['prefix']['blocks']}
            c2, c3 = current['C2']['known_links'], current['C3']
            require(not strict['accepted'] and {r['kind'] for r in strict['failures']} == {'open_confirmation'},
                    'full report')
            expected = ['open_confirmation'] if FIXED or kind == 'open_sent' else []
            require(c3['failure_kinds'] == c2['failure_kinds'] == expected, 'open consistency')
            require(c3['pair_outcome_prefix'] == ('unknown' if expected else 'success'), 'C3 outcome')
            print('C2 omitted', kind, removed, 'wrong sent digest:', wrong_digest, 'full: open_confirmation, C2 known and C3:',
                  expected, 'C3:', c3['pair_outcome_prefix'])


if __name__ == '__main__':
    require(not sys.argv[1:] or FIXED, 'use --reply14 for the repaired scorer')
    print('Offline check of', REV)
    data = archive()
    offline = scorer()
    compare_archives(data, offline)
    table_checks(data, offline)
    check_links(data, offline)
