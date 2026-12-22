"""Two local estimates and two controls. No access to schedule or reference."""
from pathlib import Path
import sys
BASE = Path(__file__).resolve().parent
if (BASE/'observe.py').exists():
    import history
else:
    sys.path.insert(0,str(BASE.parent))
    from delivery30 import adapter as history
from observe import AGE, LAB, PHASES, wire, SOURCES
from workflow_phase_review import task_intake as ti, task_cohort as joint

scope, key = history.scope, history.key
MODES = ('contrast','balanced','aligned','changed')
FAULTS = ('intact','inverted')
RULES = ('ledger','checked','missing','open')
POLICY = ti.Policy('intake','receiver',AGE)


def controls(frame, r):
    common = dict(binding=list(key(frame,r['task'])[:5]), task_id=r['task'],
                  operation_id=r['tx'], operation_version=frame['v'], root=r['root'],
                  job=r['job'], process=r['actor'], tx=r['tx'], client=r['src'], endpoint='store')
    # The receiver observes the handle after the worker's service use.
    dest = dict(common, kind=ti.DESTINATION, target=r['target'], asof_ns=r['verified'])
    yield r['verified'], dict(source_id='receiver',evidence_id=r['tx']+'-receiver',body=dest)
    yield r['at'], dict(source_id='intake',evidence_id=r['tx']+'-intake',body=r['instruction'])


def batch(frame, rule, tick):
    entries = []
    for r in frame['rows']:
        # Use the same service encoding as the archived two-operation trial.
        for event in history.sources(frame,dict(r,order=None,cases=[]),'no_context',tick):
            if rule!='open' and event['source_id'] in ('orders','anchors'):
                event['body']['items'] = r[event['source_id']]
            entries.append((frame['cut'],wire(event)))
        if rule!='ledger':
            for at,event in controls(frame,r):
                if rule!='missing' or event['source_id']!='intake':
                    entries.append((at,wire(event)))
    return sorted(entries,key=lambda x:x[0])


class Trial:
    def __init__(self,f):
        self.keys = [key(f,t) for t in f['tasks']]
        self.guards = {name:(joint.Cohort(self.keys,SOURCES) if name=='ledger'
                             else ti.Intake(self.keys,SOURCES,POLICY)) for name in RULES}

    def run(self,f,tick):
        if not (f['cut']<tick and [key(f,t) for t in f['tasks']]==self.keys):
            raise ValueError('bad cut')
        out = {t:{} for t in f['tasks']}
        for rule,guard in self.guards.items():
            items = batch(f,rule,tick)
            facts = joint.events(items,SOURCES) if rule=='ledger' else guard.events(items)
            for record in guard.cut(tick,self.keys,facts):
                expiry = record['valid_until_ns']
                if expiry is not None:
                    expiry = min(expiry,f['begin']+AGE)
                out[record['task_id']][rule]=[record['phases'],record['reason'],expiry]
        return out


def consume(packet,identity,target,begin,clock):
    checked = clock()
    out = {k:list(PHASES) for k in RULES}
    if (identity!=packet['identity'] or packet['target']!=target or
            not begin<packet['tick']<=packet['issued']<=checked<begin+AGE):
        return out
    for rule,(phases,_,expiry) in packet['answers'].items():
        if len(phases)>1 or (expiry is not None and checked<expiry):
            out[rule] = phases
    return out
