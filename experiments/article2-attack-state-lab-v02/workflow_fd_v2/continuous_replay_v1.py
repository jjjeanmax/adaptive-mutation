"""Replay a new registered FD2 cohort from source alone using the continuous interface."""
import argparse
import json
from pathlib import Path

from .admission import _bind_stream, _read, _registration, _samples, _sessions, require
from .continuous_v1 import Binding, ContinuousFD2, Enrollment, PROFILE, SCHEDULE
from .study import digest, read, write


def predict(root, registration_sha256, model_path, model_sha256, policy_path, policy_sha256, output):
    root = Path(root)
    enroll = Enrollment(root/'registration.json', registration_sha256)
    reg, reg_sha, groups = _registration(root)
    require(reg_sha == registration_sha256, 'changed registration')
    engine = ContinuousFD2(model_path, model_sha256, policy_path, policy_sha256)
    policy = read(Path(policy_path))
    require(enroll.run_id != policy['development_run_id'] and
            reg_sha != policy['development_registration_sha256'], 'expected fresh TEST cohort')
    result = {'profile':PROFILE, 'mode':'causal_as_of_replay', 'run_id':enroll.run_id,
              'model_sha256':model_sha256,'policy_sha256':policy_sha256,
              'registration_sha256':reg_sha,'source_sha256_by_group':{}, 'predictions':{}}
    previous_end = reg['registered_ns']
    for i, g in sorted(groups.items()):
        if g['split'] != 'TEST':
            continue
        group = f'g{i:03d}'
        folder = root/group
        manifest = read(folder/'manifest.json')
        require((manifest['group'],manifest['split'],manifest['run_id']) == (i,'TEST',enroll.run_id),
                'source manifest belongs to another group')
        source, pin = _read(folder/'source.json', manifest['files']['source.json'])
        bounds = _bind_stream(source, reg, i, 'TEST')
        require(bounds[0] > previous_end, 'out of order components or registration')
        previous_end = bounds[1]
        sessions = _sessions(source['sessions'])
        require(sessions.keys() == _sessions(g['sessions']).keys(), 'registered/source sessions differ')
        require(len({(v['pid'],v['pid_start']) for v in sessions.values()}) == len(sessions),
                'process binding reused across sessions')
        result['source_sha256_by_group'][group] = pin
        for sid, v in sessions.items():
            binding = Binding(enroll.run_id, i, sid, enroll.boot, enroll.clock, v['pid'],
                              v['pid_start'], v['origin_ns'])
            live = engine.enroll(enroll, binding)
            require(v['ticks'] == [v['origin_ns']+x for x in SCHEDULE] and bounds[0] <= v['origin_ns']
                    and v['ticks'][-1] <= bounds[1], 'source tick grid differs from registration')
            samples, times = _samples(v, bounds)
            cursor = 0
            for tick in v['ticks']:
                while cursor < len(samples) and times[cursor] < tick:
                    live.receive(binding, samples[cursor])
                    cursor += 1
                answer = live.decide(tick)
                result['predictions'][answer.pop('tick_id')] = answer
    require(len(result['predictions']) == 20*8*len(SCHEDULE), 'incomplete registered TEST cohort')
    write(Path(output), result)
    return {'predictions_sha256':digest(Path(output)), 'ticks':len(result['predictions'])}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--registration-sha', required=True)
    parser.add_argument('--model',type=Path,required=True)
    parser.add_argument('--model-sha',required=True)
    parser.add_argument('--policy',type=Path,required=True)
    parser.add_argument('--policy-sha',required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(predict(args.root,args.registration_sha,args.model,args.model_sha,
                             args.policy,args.policy_sha,args.output)))
