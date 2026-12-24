"""Separate-process driver of comparability55.py.  Standard library only.

Pinned commits (full hashes are checked with git rev-parse in --from-git mode):
  c10df67 = c10df67bf2bcf4063059d49aec16ecaf7311891f  frozen rules (closed_loop, 56 files + runtime v1)
  2a49542 = 2a4954253b626781fc5e838c76d21ea71cb37559  plan paired55-v1 (joint55: PLAN.md, inputs55.py, manifest.json)
  d9736f7 = d9736f72df9ac1ace61f845d9a7a78ab9b38c332  joint55/rules.json (the 56 pinned paths and LF sums)

Two ways to run (always as a separate interpreter: python -I -X utf8 -B -S driver55.py ...):
  driver55.py LOOP PLANDIR OUT
      LOOP    = closed_loop folder of a private copy of the frozen rules (c10df67);
      PLANDIR = joint55 folder of a private copy of plan paired55-v1 (2a49542);
  driver55.py --from-git REPO OUT
      extracts the pinned commits from the Git repository REPO with `git archive` into a fresh
      temporary folder (nothing is written to REPO), runs there and deletes the folder.
  OUT = JSON file to write.

Calls the frozen functions of Codex unchanged; adds nothing to their inputs.  Besides the
proposals of the five frozen modes it records, for each point, what the decision window holds
(packet keys, presence of the approval history, reply.stamp in the three records) and two
perturbation replays: the same window without packet['history'] and the same window with every
reply.stamp shifted.  They show which of the available fields a rule does not read on these inputs.
"""
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

PINNED = {
    'c10df67': 'c10df67bf2bcf4063059d49aec16ecaf7311891f',
    '2a49542': '2a4954253b626781fc5e838c76d21ea71cb37559',
    'd9736f7': 'd9736f72df9ac1ace61f845d9a7a78ab9b38c332',
}
RULES_PATH = 'analyses/article_chain_20261221/joint55/rules.json'
RULES_SHA = '4fca4fd83fc9b0d6d8913a111dc0193dfa7b301644dac176ff9bc2c54a93fa6f'
RUNTIME = 'experiments/article2-attack-state-lab-v02/workflow_queue_v1/runtime.py'
JOINT = 'analyses/article_chain_20261221/joint55'
LOOP_REL = 'analyses/article_chain_20261221/closed_loop'
MODES = ('static', 'phase', 'observable', 'ledger_phase', 'ledger_direct')
STAMP_SHIFT = 1000


def git(repo, *args):
    env = dict(os.environ, GIT_CONFIG_COUNT='3',
               GIT_CONFIG_KEY_0='safe.directory', GIT_CONFIG_VALUE_0='*',
               GIT_CONFIG_KEY_1='core.longpaths', GIT_CONFIG_VALUE_1='true',
               GIT_CONFIG_KEY_2='core.autocrlf', GIT_CONFIG_VALUE_2='false', MSYS_NO_PATHCONV='1')
    proc = subprocess.run(['git', '-C', repo, *args], env=env, capture_output=True, timeout=600)
    if proc.returncode != 0:
        raise SystemExit('git failed: ' + proc.stderr.decode('utf-8', 'replace')[-500:])
    return proc.stdout


def git_extract(repo, short, paths, dest):
    full = git(repo, 'rev-parse', '--verify', short + '^{commit}').decode().strip()
    if full != PINNED[short]:
        raise SystemExit('pinned commit mismatch: %s -> %s' % (short, full))
    data = git(repo, 'archive', '--format=tar', full, '--', *paths)
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        tf.extractall(dest, filter='data')


def from_git(repo, tmp):
    rules_raw = git(repo, 'show', PINNED['d9736f7'] + ':' + RULES_PATH)
    if hashlib.sha256(rules_raw.replace(b'\r\n', b'\n')).hexdigest() != RULES_SHA:
        raise SystemExit('rules.json at d9736f7 is not the frozen file')
    src = os.path.join(tmp, 'src_c10df67')
    plan = os.path.join(tmp, 'src_2a49542')
    git_extract(repo, 'c10df67', [*sorted(json.loads(rules_raw)), RUNTIME], src)
    git_extract(repo, '2a49542', [JOINT + '/' + n for n in ('PLAN.md', 'inputs55.py', 'manifest.json')], plan)
    return os.path.join(src, *LOOP_REL.split('/')), os.path.join(plan, *JOINT.split('/'))


def short_answer(ans):
    return dict(valid=ans.get('valid'), selected=ans.get('selected'))


def run(loop, plandir, out_path):
    sys.path.insert(0, plandir)
    import inputs55  # noqa: E402  (plan generator of Codex, 2a49542)
    sys.path.pop(0)
    sys.path.insert(0, loop)
    from ledger48 import observer as L48  # noqa: E402
    from approval49 import observer as A49  # noqa: E402
    from reservation import monitor as MON  # noqa: E402
    import estimate as EST  # noqa: E402

    rows = inputs55.generate()
    body = b''.join(json.dumps(p, separators=(',', ':'), sort_keys=True).encode() + b'\n' for p in rows)
    result = dict(input_sha256=hashlib.sha256(body).hexdigest(), n=len(rows), points={}, order=[])
    for row in rows:
        op, who, tick = row['op'], row['who'], row['tick']
        r = {}
        result['order'].append(op)
        try:
            policy0, seed, records, packet = L48.view(*row['calls'])
            r['view'] = 'ok'
            r['seed_is_int'] = type(seed) is int
        except Exception as exc:  # noqa: BLE001
            r['view'] = 'raise:' + type(exc).__name__
            result['points'][op] = r
            continue
        # what the decision window holds (identical for every mode: only the mode name differs)
        r['window'] = dict(
            packet_keys=sorted(packet) if isinstance(packet, dict) else None,
            history_present=isinstance(packet, dict) and packet.get('history') is not None,
            reply_keys=[sorted(rec['reply']) for rec in records],
            stamp_in_all_records=all('stamp' in rec['reply'] for rec in records))
        try:
            state, keep, facts, service = MON.check_inputs(who, records, tick)
            r.update(check_inputs='pass', state=state, keep=keep, facts=facts)
        except Exception as exc:  # noqa: BLE001
            r['check_inputs'] = 'raise:' + type(exc).__name__
            service = None
        if r['check_inputs'] == 'pass':
            try:
                A49.service_binding(who['operation'], service)
                r['binding'] = 'pass'
            except Exception as exc:  # noqa: BLE001
                r['binding'] = 'raise:' + type(exc).__name__
            try:
                r['codes'] = sorted(EST.classify(who['operation'], service))
            except Exception as exc:  # noqa: BLE001
                r['codes'] = 'raise:' + type(exc).__name__
        answers, no_history, stamp_shift = {}, {}, {}
        for mode in MODES:
            _, seed, records, packet = L48.view(*row['calls'])   # fresh view for every mode
            try:
                ans = A49.estimate(who, (mode, seed, records, packet), tick)
            except Exception as exc:  # noqa: BLE001
                answers[mode] = dict(exception=type(exc).__name__)
                continue
            answers[mode] = dict(valid=ans.get('valid'), selected=ans.get('selected'),
                                 phases=list(ans.get('phases') or []), evidence=ans.get('evidence'),
                                 reason=ans.get('reason'))
            # perturbation 1: the same window without the approval history
            _, seed, records, packet = L48.view(*row['calls'])
            cut = {k: v for k, v in packet.items() if k != 'history'} if isinstance(packet, dict) else packet
            try:
                no_history[mode] = short_answer(A49.estimate(who, (mode, seed, records, cut), tick))
            except Exception as exc:  # noqa: BLE001
                no_history[mode] = dict(exception=type(exc).__name__)
            # perturbation 2: the same window with every reply.stamp shifted
            _, seed, records, packet = L48.view(*row['calls'])
            shifted = [dict(rec, reply=dict(rec['reply'], stamp=rec['reply']['stamp'] + STAMP_SHIFT))
                       for rec in records]
            try:
                stamp_shift[mode] = short_answer(A49.estimate(who, (mode, seed, shifted, packet), tick))
            except Exception as exc:  # noqa: BLE001
                stamp_shift[mode] = dict(exception=type(exc).__name__)
        r['answers'] = answers
        r['without_history'] = no_history
        r['stamp_shifted'] = stamp_shift
        result['points'][op] = r

    loaded = sorted({getattr(m, '__file__', None) or '' for m in list(sys.modules.values())} - {''})
    result['loaded_files'] = loaded
    result['stamp_shift'] = STAMP_SHIFT
    with open(out_path, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(result, f, sort_keys=True)


def main(argv):
    if len(argv) == 3 and argv[0] == '--from-git':
        tmp = tempfile.mkdtemp(prefix='drv55_')
        try:
            loop, plandir = from_git(argv[1], tmp)
            run(loop, plandir, argv[2])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    elif len(argv) == 3:
        run(*argv)
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])
