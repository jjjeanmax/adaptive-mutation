"""Counterfactual checks on real service times with deliberately constructed context.

Only the service transcript and its decision grid are measured. No operation
is assigned incident ground truth. Review and confirmation of routine rights
are intentionally not used to infer incident purpose.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

from . import eve_probe as p, eve_recheck_score as audit
from ..evaluate import require
from ..task_assignment import make_registration, verified

REPORT = Path(__file__).with_name('work_renewal_replay.json')
CONTEXTS = ('notice', 'incident', 'mechanism', 'other_mechanism')
STREAMS = ('carry','renew','silent','other_task')
KINDS = {'directory':'q3','file':'q5'}


def assertions(key, begin, context):
    r = begin['reply']
    token, version, start = r['operation'], r['version'], begin['sent_ns']
    resource = r['resource']
    if context == 'other_mechanism':
        resource = 'file' if resource == 'directory' else 'directory'
    events = p.s.assertions(key,token,version,start,KINDS[resource],'healthy')
    if context in ('mechanism','other_mechanism'):
        return events
    fact = events[0]
    if context == 'notice':
        fact['body']['kind'] = 'session_incident_notice'
        fact['evidence_id'] = p.run.digest(p.run.encode([token,'session_incident_notice']))
    return [fact,make_registration(p.run.binding_fields(key),token,version,start,[fact])]


def record(counts,phase,context,stream,step,end,tick,answer):
    require(end['arrived_ns'] < tick or tick < end['sent_ns'],'ambiguous last part')
    state = 'ended' if end['arrived_ns'] < tick else 'running'
    empty = state=='ended' and step=='retry' and stream in ('carry','renew')
    if empty:
        require(answer['reason']=='operation_mismatch' and len(answer['phases'])==6,'ended work confirmed')
    else:
        require(verified(answer),'registration did not match synthetic observations')
    cell = counts['/'.join((phase,context,stream,step))]
    cell[state] += 1
    cell['width_'+str(len(answer['phases']))] += 1
    if len(answer['phases']) == 1:
        cell[state+'_singleton'] += 1
        cell[answer['phases'][0]] += 1
    if answer['reason']=='stale_work_tick':
        cell['older_snapshot'] += 1


def replay():
    data = audit.load()
    summary = audit.score(*data)
    calls,_,_,_,ticks,uses = data
    by_operation = defaultdict(dict)
    for row in calls:
        reply = row['reply']
        if reply['op']=='close' or (reply['op']=='read' and reply['parts']<3):
            continue
        by_operation[reply['operation']][reply['op']] = row
    counts = defaultdict(Counter)
    for i in range(summary['totals']['sessions']):
        for lane in (0,1):
            first = calls[30*i+lane]['reply']
            domain = ticks[8*i]['decisions']['probe']['binding'][4]
            key = ('fixture',first['session'],'one','pages',domain,first['task'])
            observers = {(context,stream):p.TaskPhaseObserver(
                key,p.v.SOURCES if stream=='carry' else p.v.STRICT,measured_work=True)
                for context in CONTEXTS for stream in STREAMS}
            for version in (0,1):
                base = 30*i + 14*version
                index = 8*i + 4*version + lane
                initial, second = ticks[index], ticks[index+2]
                renewal = uses[4*i+2*version+lane]['renewal']
                begin = calls[base+lane]
                client = p.readback(key,begin)
                phase = KINDS[client.resource]
                trace = by_operation[client.token]
                check = trace['inspect']
                neighbor = by_operation[calls[base+1-lane]['reply']['operation']]['inspect']
                for (context,stream),obs in observers.items():
                    facts = assertions(key,begin,context)
                    for event in [*facts,p.s.census(key,begin),p.s.current(key,trace['current'])]:
                        p.s.feed(obs,event,initial['installed_ns'])
                    for step,grid in [('initial',initial),('loss',second),('retry',renewal)]:
                        if step=='retry' and stream!='silent':
                            source = neighbor if stream=='other_task' else check
                            status,event = client.census('inspect',check['request']['nonce'],source,
                                                         after_ns=second['received_ns'],
                                                         before_ns=grid['tick_ns'],source='service')
                            if stream=='other_task':
                                require(status=='foreign_or_invalid' and not event,'wrong task accepted')
                            else:
                                require(event is not None,'missing check at retry')
                                p.s.feed(obs,event,check['arrived_ns'])
                        tick = grid['tick_ns']
                        record(counts,phase,context,stream,step,trace['read'],tick,obs.decide(tick))
    return dict(observed_operations=len(by_operation),counterfactual_decisions=sum(
        c['running']+c['ended'] for c in counts.values()),independent_phase_labels=0,
        incident_accuracy=None,live_delays_measured=False,source_pins=audit.HASHES,groups=dict(counts))


if __name__=='__main__':
    report = replay()
    if sys.argv[1:]==['--verify']:
        require(report==p.run.parse(REPORT.read_bytes()),'work expiry comparison changed')
        print('work expiry comparison reproduced')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
