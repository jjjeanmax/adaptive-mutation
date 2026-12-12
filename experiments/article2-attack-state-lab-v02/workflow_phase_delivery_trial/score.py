"""Audit one-stream paired decisions against held-back caller and service intervals."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

from .study import CONTENTS, HERE, MS, PLAN, schedule, store


def check(ok, message):
    if not ok:
        raise ValueError(message)


def endpoint(point, now, begin, end):
    if now is None or point is None:
        return 'unresolved'
    if len(point)==1:
        if not begin<=now<end:
            return 'false_continuation'
        return 'correct_active' if point==['q5'] else 'wrong_active_phase'
    return 'active_withheld' if begin<=now<end else 'outside_withheld'


def score(root):
    root=Path(root)
    reg=(root/'registration.json').read_bytes()
    for name,pin in json.loads(reg)['sha256'].items():
        check(sha256((root.parent/name).read_bytes()).hexdigest()==pin,'registration differs: '+name)
    ledgers=defaultdict(Counter)
    delays=defaultdict(list)
    observed=Counter()
    sessions=[]
    receipts={}
    previous=0
    phase_domain=['q0','q1','q2','q3','q4','q5']
    def unresolved(stage,span):
        for truth in ('service','caller'):
            for cohort in ('all','paced_'+str(span)):
                for mode in ('old','direct','loss','old_to_direct','old_to_loss'):
                    ledgers[truth+'/'+stage+'/'+cohort+'/'+mode]['unresolved']+=1
    for idx,span in enumerate(schedule()):
        record={'index':idx,'pacing_ms':span}
        sessions.append(record)
        paths=[root/'measured'/f'{name}-{idx:02}.json' for name in ('start','pred','ref')]
        for path in paths:
            if path.exists():
                receipts[path.name]=sha256(path.read_bytes()).hexdigest()
        if not all(p.is_file() for p in paths):
            record['outcome']='unresolved_missing_archive'
            for stage in ('receive','use'):
                unresolved(stage,span)
            continue
        start,pred,ref=(json.loads(p.read_bytes()) for p in paths)
        check(start['index']==pred['index']==ref['index']==idx and start['pacing_ms']==span and
              pred['registration']==sha256(reg).hexdigest() and ref['pred_sha256']==receipts[paths[1].name] and
              previous<start['utc_ns']<=ref['prediction_fixed_utc_ns']<=ref['ref_opened_utc_ns'],'order or hash')
        previous=ref['ref_opened_utc_ns']
        source,caller=ref['service'],ref['caller']
        out,p=pred['receiver'],pred['producer']
        token=p['target']
        check(pred['commit'] and token==caller['token']==source['token']==out['token']==p['binding'][3][7:]
              and p['binding']==out['binding'],'failed enrollment')
        expected=[x.hex() for x in CONTENTS]
        check(caller['contents']==source['contents']==expected,'independent readback')
        begin,end=source['begin'],source['end']
        check(caller['entered']<=begin<=p['snapshot']<end<=caller['returned'] and
              len(source['reads'])==3,'impossible operation interval')
        flat=[begin]+[n for pair in source['reads'] for n in pair]+[end]
        check(flat==sorted(flat),'physical reads out of order')
        check(caller['entered']<=caller['after_send']<caller['returned'],'invalid client call')
        ats=[x[0] for x in out['lifecycle']]
        events=[x[1] for x in out['lifecycle']]
        check(ats==sorted(ats) and all(e[1]==out['binding'] and e[2]==token and e[4]<=at for at,e in out['lifecycle']),
              'wrong lifecycle identity or time')
        check([e[0] for e in events]==['open','progress','finish'][:len(events)] and
              [e[3] for e in events]==list(range(1,1+len(events))),'nonconsecutive lifecycle')
        finish=next((at for at,e in out['lifecycle'] if e[0]=='finish'),None)
        if finish is not None:
            check(events[-1][4]==end,'false service completion')
        row=p['row']
        tick=row['tick_ns']
        check(p['snapshot']<=p['available']<=tick<=p['issued']<=p['send'],'producer order')
        record.update(first_read_ns=source['reads'][0][0]-begin,service_ns=end-begin,
                      active_at_issue=begin<=p['issued']<end,
                      active_at_snapshot=begin<=p['snapshot']<end)
        observed['positive_own_snapshot']+=begin<=p['snapshot']<end
        if row['phases']==['q5']:
            observed['source_singleton']+=1
        for stage,key in [('receive','delivery'),('use','use')]:
            output=out[key]
            if not output:
                record[stage]='unresolved'
                unresolved(stage,span)
                continue
            now=output['at']
            if stage=='receive':
                check(output['row']==row and output['token']==token and output['issued']==p['issued']
                      and p['send']<=now,'changed prediction')
            else:
                check(out['delivery'] and out['delivery']['at']<=now,'use without receipt')
            record[stage]={'after_end_ns':now-end,'finish_seen':False,'modes':{}}
            values={'old':row['phases']}
            for mode in ('direct','loss'):
                decision=output[mode]
                check(decision['checked_ns']==now and decision['task_token']==token and
                      decision['binding']==out['binding'] and decision['phases'] in (phase_domain,['q5']),
                      'consumer identity or phase')
                values[mode]=decision['phases']
                record[stage][mode+'_reason']=decision['reason']
            received_finish=finish is not None and finish<=now
            record[stage]['finish_seen']=received_finish
            stratum='paced_'+str(span)
            for truth,lo,hi in [('service',begin,end),('caller',caller['after_send'],caller['returned'])]:
                states={mode:endpoint(q,now,lo,hi) for mode,q in values.items()}
                record[stage]['modes'][truth]=states
                for cohort in ('all',stratum):
                    for mode,state in states.items():
                        ledgers[truth+'/'+stage+'/'+cohort+'/'+mode][state]+=1
                    for mode in ('direct','loss'):
                        ledgers[truth+'/'+stage+'/'+cohort+'/old_to_'+mode][states['old']+'->'+states[mode]]+=1
            observed[stage+'/after_end']+=now>=end
            observed[stage+'/within_ttl_and_deadline']+=0<=now-p['snapshot']<=PLAN['max_age_ms']*MS and 0<=now-tick<=PLAN['period_ms']*MS
            observed[stage+'/direct_finish_seen']+=received_finish
            observed[stage+'/true_end_still_unknown_to_direct']+=now>=end and not received_finish
            delays[stage+'/from_snapshot_ms'].append((now-p['snapshot'])/MS)
            delays[stage+'/from_tick_ms'].append((now-tick)/MS)
            delays[stage+'/relative_to_end_ms'].append((now-end)/MS)
        record['finish_arrival_after_end_ns']=finish-end if finish is not None else None
        complete=isinstance(record['receive'],dict) and isinstance(record['use'],dict)
        record['outcome']='scored' if complete else 'unresolved_missing_decision'
        if finish is not None:
            delays['direct_finish_from_source_ms'].append((finish-end)/MS)
        if complete:
            placements=tuple(record[s]['after_end_ns']<0 for s in ('receive','use'))
            expected={5:(False,False),11:(True,False),28:(True,True)}
            observed['as_planned_placement']+=placements==expected[span]
    return {'version':PLAN['version'],'scheduled':PLAN['sessions'],
            'received_complete':sum(s['outcome']=='scored' for s in sessions),
            'observed':dict(observed),'endpoints':dict(ledgers),
            'timing_ms':{key:{'n':len(v),'min':min(v),'median':median(v),'max':max(v)}
                         for key,v in delays.items()},'by_session':sessions,'sha256':receipts}


if __name__=='__main__':
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--verify',action='store_true')
    args=parser.parse_args()
    output=score(HERE)
    if args.verify:
        check(json.loads((HERE/'result.json').read_bytes())==output,'stored result differs')
    else:
        store(HERE/'result.json',output)
    print(json.dumps({k:output[k] for k in ('scheduled','received_complete','observed')},sort_keys=True))
