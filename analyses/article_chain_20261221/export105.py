"""Replay exactly one sealed observation file, without labels or receipt times."""
import argparse
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE), str(LAB)]

from external105 import MODES, decode_plan, digest, pack, parse, require, validate_answers
from phase_monitor import CURRENT, ONSET, Monitor
from phase_history import HistoryMonitor
from phase_access import AccessMonitor
from phase_replay.volume_fit import threadpool_limits

# A fixed list makes the commitment independent of unrelated imports in a notebook.
MODULES = """access background cadence competing density early entry gaps history monitor
observations onset order pace rank recovery risk schedule support survival transition volume""".split()
REPLAY = """background_check background_fit blind_windows density_fit gaps_fit onset_fit
order_check order_delivery order_faults order_fit pace_fit rank_check rank_delivery rank_fit
recovery_fit replay risk_fit support_fit survival_fit transition_fit transitions volume_fit""".split()


def fingerprints():
    paths = [LAB/('phase_'+name+'.py') for name in MODULES]
    paths.extend(LAB/'phase_replay'/(name+'.py') for name in REPLAY)
    paths.extend([HERE/'export105.py', HERE/'external105.py'])
    files = {path.relative_to(HERE.parents[1]).as_posix():
             digest(path.read_bytes().replace(b'\r\n', b'\n')) for path in paths}
    return {m:digest(pack(dict(mode=m, files=files, current=CURRENT, onset=ONSET)))
            for m in MODES}


def predict(plan_bytes, pin, observations):
    plan, ends = decode_plan(plan_bytes, pin)
    require(plan['models'] == fingerprints(), 'incorrect algorithms')
    require(digest(observations) == plan['observation_sha256'], 'observation digest')
    require(observations.endswith(b'\n'), 'truncated observation file')
    packets = []
    with threadpool_limits(limits=1):
        engines = (Monitor('agree'), HistoryMonitor('sustained'), AccessMonitor('access'))
        for line in observations[:-1].split(b'\n'):
            row = parse(line)
            require(type(row) is dict and type(row.get('session')) is str
                    and type(row.get('task')) is str, 'invalid scope')
            key = row['session'], row['task']
            require(key in ends and type(row.get('tick')) is int
                    and row['tick'] <= ends[key] and row.get('final') is (row['tick'] == ends[key]),
                    'unplanned observation')
            for engine in engines:
                packets.append(engine.update(row))
    result = pack(dict(version='predictions105/1', plan_sha256=pin, models=plan['models'],
                       observation_sha256=plan['observation_sha256'], rows=packets))
    validate_answers(plan_bytes, pin, result, digest(result))
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--models', action='store_true')
    cli.add_argument('paths', nargs='*', metavar='PLAN PLAN_SHA OBSERVATIONS OUTPUT')
    args = cli.parse_args()
    if args.models and not args.paths:
        print(pack(fingerprints()).decode('ascii'))
        return
    if args.models or len(args.paths) != 4:
        cli.error('use --models alone or supply PLAN PLAN_SHA OBSERVATIONS OUTPUT')
    plan, pin, observations, output = args.paths
    blob = predict(Path(plan).read_bytes(), pin, Path(observations).read_bytes())
    with Path(output).open('xb') as f:
        f.write(blob)
    print(digest(blob))


if __name__ == '__main__':
    main()
