"""Audit the scope of each quiet reply without disclosing any task pseudonyms."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import prefix150
import prefix154
import trial157 as t
import live96
import pilot132
from phase_response_order import admissible, ALL
from prepare135 import read, save, check


def audit(stem,manifest):
    prefix150.verify(manifest)
    support=read('support155')['groups']
    for group,total in (('train',142341),('tune',70695)):
        y=support[group]['counts']
        check(y['no_http_2s']==0 and y['rows']==total)
    archive=t.read_path(stem+'_evidence.zip')
    check(t.audit(archive,Path(stem+'_SHA256SUMS.json').read_bytes())==read('trial157'))
    table=defaultdict(Counter)
    labels=defaultdict(Counter)
    requests=0
    with live96.frozen.threadpool_limits(limits=1):
        for run in json.loads(archive['runs.json'])['runs']:
            def journal(prefix):
                name=t.one(k for k in archive if k.startswith(run['run']+'/'+prefix) and k.endswith('.jsonl'))
                return [json.loads(row) for row in archive[name].splitlines()]
            rec=journal('journals/recipient-')
            coord=journal('journals/coordinator')
            ctl=journal('loop/controller-')
            for est in (r for r in ctl if r['event']=='estimate'):
                packet=est['input']
                trace=prefix154.Trace(live96.Stream())
                reply=pilot132.estimate(trace,packet)
                check(est['reply']==reply)
                requests+=1
                block=est['block']
                obs=t.event(rec,'observe',block)
                for answer in reply['tasks']:
                    alias=answer['task']
                    first=trace.rows[alias][16]
                    check(answer['request_ns']==800_000_000)
                    key=est['aliases'][alias]
                    decl=t.one(r for r in coord if r['event']=='declare' and r['block']==block and r['key']==key)
                    complete=any(r['event']=='part' and r['part']==3 and r['seq']<obs['seq']
                                 for r in t.bound(rec,decl))
                    name='A' if decl['side']=='regular' else ('B_done' if complete else 'B_running')
                    row=table[name]
                    row['n']+=1
                    row['current_'+str(first['current'])]+=1
                    row['interval_'+str(first['interval'])]+=1
                    row[answer['reason']]+=1
                    labels[name][answer['label'] or 'unknown']+=1
                    mask=sum(1<<q for q in answer['possible'])
                    # No matches for this kind of observation in either calibration population.
                    check(admissible(mask,calibrated=False,complete=True).phases==ALL)
                    row['unsupported_source']+=1
    check(requests==144)
    return dict(packets=requests,by_role=table,old=labels,source=t.TRIAL,program=t.PROGRAM)


if __name__=='__main__':
    save('trial158',audit(*sys.argv[1:3]),sys.argv[3:])
