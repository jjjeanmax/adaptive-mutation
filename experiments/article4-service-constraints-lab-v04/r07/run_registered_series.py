"""Execute the finite, prospectively registered r07 linked-version study once.

Only the fixed loopback fixture is available. Scientific negative branches
remain outcomes; a technical failure stops execution with its original record.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
DATA = HERE / 'data'
LOGS = HERE / 'logs'


def now():
    return datetime.now(timezone.utc).isoformat()


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read(path):
    return json.loads(Path(path).read_text())


def verify_registered_files():
    registered = read(HERE / 'registration.json')
    checks = {
        HERE / 'plan.json': registered['plan_sha256'],
        HERE / 'PROTOCOL_RU.md': registered['protocol_sha256'],
        HERE / 'run_registered_series.py': registered['orchestration_sha256'],
        HERE.parent / 'r02' / 'analyze.py': registered['raw_analysis_sha256'],
    }
    checks.update({HERE / name: value for name, value in registered['source_sha256'].items()})
    checks.update({HERE / name: value for name, value in registered['presampling_check_reports'].items()})
    for path, digest in checks.items():
        if sha(path) != digest:
            raise ValueError('Registered file changed: ' + str(path))
    if registered['analysis_sha256'] != sha(HERE / 'analyze.py'):
        raise ValueError('Independent analyzer differs from registration')
    return registered


def save_state(state):
    (LOGS / 'series_state.json').write_text(
        json.dumps(state, ensure_ascii=False, indent=2) + '\n')


def run_stage(label, args, state):
    verify_registered_files()
    log = LOGS / (label + '.log')
    if log.exists():
        raise ValueError('No stage log may be overwritten: ' + label)
    state.update(active_step=label, step_started_utc=now())
    save_state(state)
    print(json.dumps({'event': 'start', 'step': label, 'utc': now()}), flush=True)
    with log.open('x') as out:
        proc = subprocess.Popen([sys.executable, *args], cwd=HERE.parent,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1)
        for line in proc.stdout:
            out.write(line)
            out.flush()
            print(line.rstrip(), flush=True)
        code = proc.wait()
    if code:
        raise RuntimeError(f'{label} failed with status {code}; original log retained')
    state['completed_steps'].append({'step': label, 'finished_utc': now(),
                                     'log_sha256': sha(log)})
    save_state(state)


def main():
    if DATA.exists() or LOGS.exists():
        raise SystemExit('Existing r07 data/logs: no rerun, replacement or selective restart')
    registration = verify_registered_files()
    LOGS.mkdir()
    state = {'started_utc': now(), 'status': 'running', 'planned_maximum_windows': 255,
             'design': 'one linked lifecycle with at most two forecast versions',
             'registration_commit': registration['commit'], 'completed_steps': []}
    save_state(state)
    terminal_cycle = None
    try:
        run_stage('pilot', ['r07/runner.py', 'pilot'], state)
        run_stage('audit_pilot', ['r07/analyze.py', '--stage', 'pilot'], state)
        for cycle in (1, 2):
            c = str(cycle)
            run_stage(f'c{cycle}_calibration', ['r07/runner.py', 'calibration', '--cycle', c], state)
            run_stage(f'c{cycle}_freeze', ['r07/runner.py', 'freeze', '--cycle', c], state)
            run_stage(f'c{cycle}_audit_calibration', ['r07/analyze.py', '--stage', 'calibration', '--cycle', c], state)
            outcome = read(DATA / f'cycle{cycle:02d}' / 'calibration_outcome.json')
            if not outcome['forecast_build_eligible']:
                terminal_cycle = cycle
                state['terminal_calibration_version'] = 'U' + c
                state['terminal_calibration_reason'] = outcome['forecast_build_refusal']
                save_state(state)
                print(json.dumps({'event': 'terminal_linked_lifecycle', 'cycle': cycle,
                                  'reason': outcome['forecast_build_refusal']}), flush=True)
                break
            run_stage(f'c{cycle}_qualification', ['r07/runner.py', 'qualification', '--cycle', c], state)
            run_stage(f'c{cycle}_freeze_qualification', ['r07/runner.py', 'freeze-qualification', '--cycle', c], state)
            run_stage(f'c{cycle}_audit_qualification', ['r07/analyze.py', '--stage', 'qualification', '--cycle', c], state)
            run_stage(f'c{cycle}_freeze_admission', ['r07/runner.py', 'freeze-admission', '--cycle', c], state)
            run_stage(f'c{cycle}_audit_admission', ['r07/analyze.py', '--stage', 'admission', '--cycle', c], state)
            run_stage(f'c{cycle}_evaluation', ['r07/runner.py', 'evaluation', '--cycle', c], state)
            run_stage(f'c{cycle}_audit_evaluation', ['r07/analyze.py', '--stage', 'evaluation', '--cycle', c], state)
        run_stage('audit_all', ['r07/analyze.py', '--stage', 'all', '--out', str(HERE / 'analysis_final')], state)
        result = read(HERE / 'analysis_final' / 'summary.json')
        if not result.get('assigned_lifecycle_fully_accounted'):
            raise RuntimeError('The assigned linked lifecycle is not fully accounted for')
        expected = {None: (255, 0), 1: (39, 216), 2: (165, 90)}[terminal_cycle]
        actual = (result['observed_windows'], result['unexecuted_conditional_windows'])
        if actual != expected:
            raise RuntimeError(f'Lifecycle counts disagree: expected {expected}, observed {actual}')
        verify_registered_files()
        state.update(status='completed', finished_utc=now(),
                     observed_windows=result['observed_windows'],
                     unexecuted_conditional_windows=result['unexecuted_conditional_windows'])
    except BaseException as exc:
        state.update(status='failed', failed_utc=now(), error=type(exc).__name__ + ': ' + str(exc))
        save_state(state)
        raise
    save_state(state)
    print(json.dumps({'event': 'series_complete', **state}, ensure_ascii=False), flush=True)


if __name__ == '__main__':
    main()
