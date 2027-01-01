"""One separately registered hosted-CI execution of unchanged r07 sources.

Only the harmless loopback fixture in r07 is executed. This wrapper controls
provenance and output locations; it does not change any measurement or rule.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
REPO = HERE.parents[2]


def now():
    return datetime.now(timezone.utc).isoformat()


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + '\n', encoding='utf-8')


def verify_files():
    request = read(HERE / 'RUN_REQUEST.json')
    for relative, expected in request['files_sha256'].items():
        rel = Path(relative)
        if rel.is_absolute() or '..' in rel.parts:
            raise ValueError('Unsafe registered input path')
        if sha(REPO / rel) != expected:
            raise ValueError('Registered input changed: ' + relative)
    original = read(LAB / 'r07/registration.json')
    checks = {LAB / 'r07' / k: v for k, v in original['source_sha256'].items()}
    checks.update({LAB / 'r07' / k: v for k, v in original['presampling_check_reports'].items()})
    for name, key in [('plan.json', 'plan_sha256'), ('PROTOCOL_RU.md', 'protocol_sha256'),
                      ('run_registered_series.py', 'orchestration_sha256')]:
        checks[LAB / 'r07' / name] = original[key]
    checks[LAB / 'r02/analyze.py'] = original['raw_analysis_sha256']
    for path, digest in checks.items():
        if sha(path) != digest:
            raise ValueError('Original r07 registered source changed: ' + str(path))
    return request


def git(*args):
    return subprocess.check_output(['git', *args], cwd=REPO, text=True).strip()


def environment():
    keys = {'actions': 'GITHUB_ACTIONS', 'run_id': 'GITHUB_RUN_ID', 'run_attempt': 'GITHUB_RUN_ATTEMPT',
            'sha': 'GITHUB_SHA', 'ref': 'GITHUB_REF', 'job': 'GITHUB_JOB',
            'runner_environment': 'RUNNER_ENVIRONMENT', 'runner_name': 'RUNNER_NAME',
            'runner_os': 'RUNNER_OS', 'runner_arch': 'RUNNER_ARCH',
            'image_os': 'ImageOS', 'image_version': 'ImageVersion'}
    cpu_models = sorted({line.split(':', 1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines()
                         if line.startswith('model name')})
    source = read(HERE / 'source_forecast.json')
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    return {'recorded_utc': now(), 'github': {k: os.environ.get(v) for k, v in keys.items()},
            'host': {'boot_id': boot, 'pid_namespace_inode': os.stat('/proc/self/ns/pid').st_ino,
                     'os_release': Path('/etc/os-release').read_text(), 'platform': platform.platform(),
                     'kernel': platform.release(), 'architecture': platform.machine(),
                     'python': sys.version, 'python_executable': sys.executable,
                     'python_implementation': platform.python_implementation(),
                     'cpu_models': cpu_models, 'available_cpu_affinity': sorted(os.sched_getaffinity(0)),
                     'cpu_count': os.cpu_count(), 'perf_counter_resolution_s': time.get_clock_info('perf_counter').resolution},
            'source_boot_ids': source['source_boot_ids'], 'separate_boot_observed': boot not in source['source_boot_ids'],
            'interpretation': 'Separately allocated hosted CI execution environment; physical host independence is not established.'}


def validate_ci(env, request):
    gh = env['github']
    if not (gh['actions'] == 'true' and gh['runner_environment'] == 'github-hosted'
            and gh['runner_os'] == 'Linux' and gh['run_attempt'] == '1'
            and gh['ref'] == 'refs/heads/article4-v0.14-r08' and env['separate_boot_observed']):
        raise ValueError('Expected first attempt on a separately allocated hosted Linux CI runner')
    if sys.version_info[:3] != (3, 12, 16):
        raise ValueError('Registered CPython version differs')
    head = git('rev-parse', 'HEAD')
    parent = git('rev-parse', 'HEAD^')
    if head != gh['sha'] or parent != request['registered_commit']:
        raise ValueError('Run request must directly follow the registered protocol commit')
    relative = (HERE / 'RUN_REQUEST.json').relative_to(REPO).as_posix()
    if git('diff', '--name-only', parent, head).splitlines() != [relative]:
        raise ValueError('Only the first run request may change after registration')
    prior = subprocess.run(['git', 'cat-file', '-e', parent + ':' + relative], cwd=REPO,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if prior.returncode == 0:
        raise ValueError('Run request already existed; no repeated measurement attempt')
    for path, digest in request['files_sha256'].items():
        payload = subprocess.check_output(['git', 'show', parent + ':' + path], cwd=REPO)
        if hashlib.sha256(payload).hexdigest() != digest:
            raise ValueError('Registration does not match the published parent commit: ' + path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=HERE / 'evidence')
    parser.add_argument('--check-only', action='store_true')
    args = parser.parse_args(argv)
    request = verify_files()
    if args.check_only:
        print(json.dumps({'registered_files_verified': len(request['files_sha256']), 'physical_windows': 0}))
        return 0
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    env = environment()
    write(out / 'environment.json', env)
    state = {'study': 'r08', 'started_utc': now(), 'status': 'preflight', 'planned_maximum_windows': 255,
             'registered_commit': request['registered_commit'], 'run_commit': env['github']['sha'],
             'attempt': 1, 'completed_steps': []}
    write(out / 'series_state.json', state)

    def stage(label, arguments):
        verify_files()
        state.update(status='running', active_step=label, step_started_utc=now())
        write(out / 'series_state.json', state)
        path = out / 'logs' / (label + '.log')
        path.parent.mkdir(exist_ok=True)
        print(json.dumps({'event': 'start', 'step': label, 'utc': now()}), flush=True)
        with path.open('x', encoding='utf-8') as log:
            process = subprocess.Popen([sys.executable, '-B', *arguments], cwd=LAB,
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
            for line in process.stdout:
                log.write(line); log.flush(); print(line.rstrip(), flush=True)
            code = process.wait()
        if code:
            raise RuntimeError(label + ' failed with status ' + str(code))
        verify_files()
        state['completed_steps'].append({'step': label, 'finished_utc': now(), 'log_sha256': sha(path)})
        write(out / 'series_state.json', state)

    def measure(name, cycle=None):
        label = ('c' + str(cycle) + '_' if cycle else '') + name.replace('-', '_')
        command = ['r07/runner.py', name, '--out', str(out / 'data')]
        if cycle: command += ['--cycle', str(cycle)]
        stage(label, command)

    def audit(name, cycle=None, final=False):
        label = ('c' + str(cycle) + '_' if cycle else '') + 'audit_' + name
        dest = out / ('analysis_final' if final else 'stage_audits/' + label)
        command = ['r07/analyze.py', '--stage', name, '--data', str(out / 'data'), '--out', str(dest)]
        if cycle: command += ['--cycle', str(cycle)]
        stage(label, command)

    try:
        validate_ci(env, request)
        for relative in [*request['files_sha256'], (HERE / 'RUN_REQUEST.json').relative_to(REPO).as_posix()]:
            target = out / 'source_snapshot' / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPO / relative, target)
        measure('pilot'); audit('pilot')
        terminal = None
        for cycle in (1, 2):
            measure('calibration', cycle); measure('freeze', cycle); audit('calibration', cycle)
            outcome = read(out / 'data' / f'cycle{cycle:02d}' / 'calibration_outcome.json')
            if not outcome['forecast_build_eligible']:
                terminal = cycle
                state['terminal_calibration_version'] = cycle
                state['terminal_calibration_reason'] = outcome['forecast_build_refusal']
                break
            measure('qualification', cycle); measure('freeze-qualification', cycle); audit('qualification', cycle)
            measure('freeze-admission', cycle); audit('admission', cycle)
            measure('evaluation', cycle); audit('evaluation', cycle)
        audit('all', final=True)
        result = read(out / 'analysis_final/summary.json')
        expected = {None: (255, 0), 1: (39, 216), 2: (165, 90)}[terminal]
        actual = (result.get('observed_windows'), result.get('unexecuted_conditional_windows'))
        if not result.get('assigned_lifecycle_fully_accounted') or actual != expected:
            raise ValueError('Assigned linked lifecycle is not fully accounted for')
        stage('audit_transfer', ['r08/audit_transfer.py', '--evidence', str(out), '--out', str(out / 'transfer_audit.json')])
        state.update(status='completed', finished_utc=now(), observed_windows=actual[0],
                     unexecuted_conditional_windows=actual[1], terminal_calibration_version=terminal)
    except BaseException as exc:
        state.update(status='failed', failed_utc=now(), error=type(exc).__name__ + ': ' + str(exc))
        write(out / 'series_state.json', state)
        raise
    write(out / 'series_state.json', state)
    print(json.dumps({'event': 'series_complete', **state}, ensure_ascii=False), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
