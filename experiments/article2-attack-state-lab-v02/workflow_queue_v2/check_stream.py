"""Verify the deployed stream against a pinned blind archival prediction, without truth."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from .runtime import require
from .stream import Service,MODEL_SHA,POLICY_SHA,VERSION


def hashed(path,pin):
    raw=Path(path).read_bytes()
    require(sha256(raw).hexdigest()==pin,'unexpected input digest')
    return json.loads(raw)


def verify(root,forecast,pin,model,policy):
    saved=hashed(forecast,pin)
    reg=hashed(root/'registration.json',saved['registration_sha256'])
    require(saved['run_id']==reg['run_id'] and (saved['model_sha256'],saved['policy_sha256'])==
            (MODEL_SHA,POLICY_SHA),'incompatible forecast')
    service=Service(model,policy)
    audited=set()
    groups=[g for g in reg['groups'] if g['split']=='TEST']
    matched={'points':0,'probabilities':0}
    for group in groups:
        num=group['group']
        name=f'g{num:03d}'
        src=hashed(root/name/'source.json',saved['source_sha256_by_group'][name])
        require(src['run_id']==reg['run_id'] and src['boot']==reg['boot'] and src['clock']==reg['clock']
                and src['group']==num and src['split']=='TEST','input registration mismatch')
        registry={s['sid']:s['tick_offsets_ns'] for s in group['sessions']}
        require(set(registry)=={s['sid'] for s in src['sessions']},'unexpected session')
        for observed in src['sessions']:
            sid=observed['sid']
            origin=observed['origin_ns']
            ticks=observed['ticks']
            require(ticks==[origin+v for v in registry[sid]],'tick schedule mismatch')
            binding=(reg['run_id'],num,sid,reg['boot'],reg['clock'],observed['pid'],observed['pid_start'],origin)
            session=service.enroll(binding)
            def compare(row):
                key=row['tick_id']
                require(key not in audited,'duplicated original tick')
                reference=saved['predictions'][key]
                for field in ('point','measured_probability','decision_basis','reason','age_ns',
                              'assumed_prevalence','history_peak'):
                    require(row[field]==reference[field],f'forecast mismatch on {field} at {key}')
                matched['points']+=2
                matched['probabilities']+=sum(p is not None for p in row['measured_probability'].values())
                audited.add(key)
            for sample in observed['samples']:
                t=sample['received_ns']
                if t>ticks[-1]:
                    break
                session.receive(binding,sample,t,compare)
            service.close(session,ticks[-1],compare)
    require(audited==saved['predictions'].keys(),'unmatched original ticks')
    return {'version':VERSION,'ticks':len(audited),'binary_answers_equal':matched['points'],
            'measured_probabilities_exactly_equal':matched['probabilities'],'forecast_sha256':pin,
            'model_sha256':MODEL_SHA,'policy_sha256':POLICY_SHA,'reference_source_only':True}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    here=Path(__file__).parent
    parser.add_argument('capture',type=Path)
    parser.add_argument('forecast',type=Path)
    parser.add_argument('--prediction-sha',required=True)
    parser.add_argument('--model',type=Path,default=here/'measured/wq2-model.json')
    parser.add_argument('--policy',type=Path,default=here/'measured/wq2-policy.json')
    a=parser.parse_args()
    print(json.dumps(verify(a.capture,a.forecast,a.prediction_sha,a.model,a.policy),indent=2))
