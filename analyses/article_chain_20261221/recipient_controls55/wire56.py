"""Protocol examples for local or separated technical controls. No executable policy."""
import json
from uuid import uuid4


def uid():
    return uuid4().hex


def pair():
    scope = dict(run_id=uid(), block=uid())
    tasks = [dict(session=uid(), task=uid(), operation=uid(),
                  operation_type='deliver-3-parts', request_ids=[uid() for _ in range(4)])
             for _ in range(2)]
    meter = dict(type='block', **scope, tasks=tasks, duration_ms=3300)
    # The recipient sees the opening of one opaque task at a time.
    opens = [dict(type='open', **scope, **{k:v for k,v in task.items() if k!='request_ids'},
                  lease=uid()) for task in reversed(tasks)]
    return meter, opens


def check(block, opens):
    def require(test):
        if not test:
            raise ValueError('invalid declaration')

    def opaque(s):
        return type(s) is str and len(s)==32 and all(c in '0123456789abcdef' for c in s)

    require(type(block) is dict and set(block)=={'type','run_id','block','tasks','duration_ms'}
            and block['type']=='block' and type(block['duration_ms']) is int
            and block['duration_ms']==3300 and type(block['tasks']) is list
            and type(opens) is list and len(block['tasks'])==len(opens)==2)
    scope = {k:block[k] for k in ('run_id','block')}
    ids = list(scope.values())
    keys = ('session','task','operation','operation_type')
    claims = []
    for task in block['tasks']:
        require(type(task) is dict and set(task)==set(keys)|{'request_ids'}
                and task['operation_type']=='deliver-3-parts'
                and type(task['request_ids']) is list and len(task['request_ids'])==4)
        claims.append({k:task[k] for k in keys})
        ids.extend([task[k] for k in keys[:3]]+task['request_ids'])
    for msg in opens:
        require(type(msg) is dict and set(msg)==set(keys)|set(scope)|{'type','lease'}
                and msg['type']=='open' and all(msg[k]==v for k,v in scope.items()))
        ids.append(msg['lease'])
        claim = {k:msg[k] for k in keys}
        require(claim in claims)
        claims.remove(claim)
    require(all(map(opaque, ids)) and len(ids)==len(set(ids)))


if __name__ == '__main__':
    block, opens = pair()
    check(block, opens)
    for message in (block, *opens):
        print(json.dumps(message, separators=(',',':')))
