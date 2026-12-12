"""Replay the preregistered W-Q1 comparator on independent W-Q2 source only."""
import argparse
import json
from pathlib import Path

from workflow_queue_v1.dataset import PARTITIONS,digest,partition,read,registration
from workflow_queue_v1.runtime import SCHEDULE,load_model,require
from workflow_queue_v1.study import write


def predict(root,model_path,mpin,policy_path,ppin,output):
    root=Path(root)
    reg,_=registration(root)
    plan=reg['replication']
    reference=plan['paired_reference']
    require(reference['profile']=='W-Q1' and reference['model_sha256']==mpin and
            reference['policy_sha256']==ppin,'paired registration does not authorize these artifacts')
    engine=load_model(model_path,mpin,policy_path,ppin)
    require(engine.policy['registration_sha256']==plan['parent_registration_sha256'] and
            engine.policy['runtime_sha256']==reference['runtime_sha256'],'paired source or runtime mismatch')
    rows,_,pin,span=partition(root,'TEST',False)
    require(span[0]>engine.policy['policy_end_ns'],'TEST overlaps source of prior policy')
    out={'profile':'W-Q1','mode':'causal_as_of_replay','run_id':reg['run_id'],'registration_sha256':
         digest(root/'registration.json'),'model_sha256':mpin,'policy_sha256':ppin,
         'source_dataset_sha256':pin,'source_sha256_by_group':{},'predictions':{}}
    for i in PARTITIONS['TEST']:
        name=f'g{i:03d}'
        path=root/name/'source.json'
        out['source_sha256_by_group'][name]=digest(path)
        for s in read(path)['sessions']:
            bind=(reg['run_id'],i,s['sid'],reg['boot'],reg['clock'],s['pid'],s['pid_start'],s['origin_ns'])
            live=engine.enroll(bind,SCHEDULE)
            it=iter(s['samples'])
            nxt=next(it,None)
            for tick in s['ticks']:
                while nxt is not None and nxt['received_ns']<tick:
                    live.receive(bind,nxt)
                    nxt=next(it,None)
                ans=live.decide(tick)
                out['predictions'][ans.pop('tick_id')]=ans
    require(set(out['predictions'])=={r['tick_id'] for r in rows},'incomplete paired prediction grid')
    return {'predictions_sha256':write(Path(output),out),'ticks':len(rows)}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    for option in ('model','model-sha','policy','policy-sha','output'):
        parser.add_argument('--'+option,required=True)
    args=parser.parse_args()
    print(json.dumps(predict(args.root,args.model,args.model_sha,args.policy,args.policy_sha,args.output)))
