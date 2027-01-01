"""Run the finite preregistered r06 loopback experiment exactly once.

No target argument exists. Each measured stage uses the fixed local fixture.
Scientific negative outcomes are retained; technical failures stop execution.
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


def save_state(state):
    (LOGS / 'series_state.json').write_text(
        json.dumps(state, ensure_ascii=False, indent=2) + '\n')


def run_stage(label, args, state):
    registered = read(HERE / 'registration.json')
    if registered['orchestration_sha256'] != sha(__file__):
        raise ValueError('Registered orchestration file changed')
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
        raise SystemExit('Existing r06 data/logs: no rerun, replacement or selective restart')
    registration = read(HERE / 'registration.json')
    if registration['orchestration_sha256'] != sha(__file__):
        raise SystemExit('Orchestrator differs from preregistration')
    LOGS.mkdir()
    state = {'started_utc': now(), 'status': 'running', 'planned_maximum_windows': 255,
             'registration_commit': registration['commit'], 'completed_steps': []}
    save_state(state)
    try:
        run_stage('pilot', ['r06/runner.py', 'pilot'], state)
        run_stage('audit_pilot', ['r06/analyze.py', '--stage', 'pilot'], state)
        for cycle in (1, 2):
            c = str(cycle)
            run_stage(f'c{cycle}_calibration', ['r06/runner.py', 'calibration', '--cycle', c], state)
            run_stage(f'c{cycle}_freeze', ['r06/runner.py', 'freeze', '--cycle', c], state)
            run_stage(f'c{cycle}_audit_calibration', ['r06/analyze.py', '--stage', 'calibration', '--cycle', c], state)
            outcome = read(DATA / f'cycle{cycle:02d}' / 'calibration_outcome.json')
            if not outcome['forecast_build_eligible']:
                print(json.dumps({'event': 'terminal_calibration', 'cycle': cycle,
                                  'reason': outcome['forecast_build_refusal']}), flush=True)
                continue
            run_stage(f'c{cycle}_qualification', ['r06/runner.py', 'qualification', '--cycle', c], state)
            run_stage(f'c{cycle}_freeze_qualification', ['r06/runner.py', 'freeze-qualification', '--cycle', c], state)
            run_stage(f'c{cycle}_audit_qualification', ['r06/analyze.py', '--stage', 'qualification', '--cycle', c], state)
            run_stage(f'c{cycle}_evaluation', ['r06/runner.py', 'evaluation', '--cycle', c], state)
            run_stage(f'c{cycle}_audit_evaluation', ['r06/analyze.py', '--stage', 'evaluation', '--cycle', c], state)
        run_stage('audit_all', ['r06/analyze.py', '--stage', 'all', '--out', str(HERE / 'analysis_final')], state)
        result = read(HERE / 'analysis_final/summary.json')
        if not result.get('assigned_lifecycle_fully_accounted'):
            raise RuntimeError('The assigned lifecycle is not fully accounted for')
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
