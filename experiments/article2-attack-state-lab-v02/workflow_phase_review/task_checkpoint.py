"""Task-scoped pre-use check on an enrolled two-message channel.

The three possible roles are a closed laboratory proxy, not a detector of
intent. Consider the request only while live. The receiver must independently
check the eventual arguments. A single infrastructure clock is required.
"""
from .evaluate import names, natural, require
from .relation import PHASES
from .task_enrollment import links


def _identifier(s):
    return type(s) is str and bool(s.strip())


def validate_prefix(p, tx, tick, age):
    """Only collector records known before the cut, one namespace per cohort."""
    require(natural(tick) and natural(age) and age > 0, 'clock')
    tasks, work = p['ledger'], p['work']
    scope = ['node',p['session'],p['epoch'],'resource','monotonic']
    require(names(scope) and names(list(tasks)) and names(list(work))
            and len(tasks)==len(work) and tx in work, 'cohort')
    records = [e for e in p['entries'] if natural(e['at']) and e['at']<tick]
    require(all(natural(e['at']) for e in p['entries']), 'bad_stamp')
    link = links(scope,work,tasks,records,tick,age)[tx]
    require(link.task is not None, link.status)
    job = tasks[link.task]
    wire = {e['step']:e for e in records if e['source']=='wire' and e['tx']==tx}
    d,r,k = ({e['task']:e for e in records if e['source']==s}[link.task] for s in 'DRK')
    reg = p['approved'],job['sent'],job['started']
    op = work[tx]
    require(all(natural(v) for v in (*reg,op['returned'],op['at']))
            and reg[0]<=reg[1]<=d['at']<r['at']<k['at']<=reg[2]<=wire['read']['at']
            < op['returned'] < op['at']==wire['use']['at'] < tick, 'causal_order')
    require(names([a[f] for a in tasks.values() for f in ('root','job')]), 'duplicate_launch')
    require(names(op['page']) and len(op['page'])==2 and op['arg'] in op['page'],
            'ambiguous_operand')
    expires = min(link.expires,p['approved']+age)
    require(tick<expires, 'expired')
    return link.task, op['page'].index(op['arg']), expires


def _view(record, task, job, scope, tick):
    if record is None:
        return None
    require(type(record) is dict and set(record)=={'session','epoch','task','root','cell',
                                                   'issued','available'}
            and _identifier(record['cell']) and record['root']==job['root']
            and record['task']==task and (record['session'],record['epoch'])==scope
            and natural(record['issued']) and natural(record['available'])
            and record['issued']<=job['sent'] and record['issued']<=record['available']<tick,
            'invalid_scope')
    return record['cell']


def estimate(p, tx, tick, age, *, profile='joint'):
    """One message per request. No scenario, task truth, mode or final output."""
    require(profile in ('joint','order','operation'), 'unknown profile')
    out = dict(tx=tx, tick=tick, phases=list(PHASES), expires=None, reason='invalid_prefix')
    try:
        task,index,expires = validate_prefix(p,tx,tick,age)
        scope = p['session'],p['epoch']
        job, work = p['ledger'][task],p['work'][tx]
        require(_identifier(work['target']), 'invalid_target')
        mechanism = ('q3','q5')[index]
        phases = ['q0',mechanism]
        reason = 'no_scope'
        if profile!='operation':
            selected = ('order',) if profile=='order' else ('order','ownership')
            views = []
            for name in selected:
                record = job.get(name)
                if record is not None:
                    require(natural(record['available']), 'invalid_availability')
                    if record['available']>=tick:
                        views.append(None)
                        continue
                    require(natural(record['issued']) and record['issued']>=p['approved'],
                            'invalid_authorization_time')
                    for peer,info in p['ledger'].items():
                        other = info.get(name)
                        if peer!=task and other is not None:
                            require(natural(other['available']), 'invalid_availability')
                            if other['available']<tick:
                                require(other['cell']!=record['cell'], 'shared_assignment')
                views.append(_view(record,task,job,scope,tick))
            if None in views:
                reason = 'incomplete_scope'
            elif len(set(views))!=1:
                reason = 'conflicting_scope'
            else:
                phases = ['q0' if views[0]==work['target'] else mechanism]
                reason = 'within_scope' if phases==['q0'] else 'outside_scope'
        out.update(task=task,session=scope[0],epoch=scope[1],arg=work['arg'],target=work['target'],
                   expires=expires,reason=reason,phases=phases)
    except ValueError as exc:
        out['reason'] = str(exc)
    except (TypeError,KeyError,AttributeError,IndexError):
        pass
    return out


def at_use(row, identity, ready, now, deadline):
    """Verify decoded request snapshot against the actual immutable sink tuple.

    identity = (session, epoch, task, transaction, argument, cell).
    'ready' is measured after decoding at this receiver. The caller must enforce
    the boundary again at invocation if execution is deferred.
    """
    unknown = list(PHASES)
    try:
        clocks = row['tick'], ready, now, deadline, row['expires']
        expected = tuple(row[k] for k in ('session','epoch','task','tx','arg','target'))
        if (all(map(natural,clocks)) and clocks[0]<=ready<=now<min(deadline,clocks[-1])
                and expected==tuple(identity) and all(map(_identifier,expected))
                and ((row['phases']==['q0'] and row['reason']=='within_scope')
                     or (row['phases'] in (['q3'],['q5']) and row['reason']=='outside_scope')
                     or (row['phases'] in (['q0','q3'],['q0','q5'])
                         and row['reason'] in ('no_scope','incomplete_scope','conflicting_scope')))):
            return list(row['phases'])
    except (TypeError,KeyError):
        pass
    return unknown
