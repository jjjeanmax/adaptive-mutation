"""Passive two-column dependency estimate. A field outside a grant does not establish intent."""

IDENTITY = ('session','task','version','operation')
PURPOSE = ('q0','q3','q5')
FOUR = (0,1,2,3)


def infer(identity, source, worker, audit, tick, ttl):
    """Match complete snapshots and preserve all column origins consistent with the bytes.

    Dimensions are binary. A bit is set if its operand comes from the alternative
    row. A duplicate value need not come from the row permitted in the grant.
    Neither the replay results nor an episode or a task label enters the rule.
    """
    try:
        def integer(x):
            return type(x) is int and x >= 0
        def need(ok):
            if not ok:
                raise ValueError('inconsistent use')
        need(integer(tick) and integer(ttl) and ttl > 0 and integer(identity['version'])
             and identity['version'] > 0 and all(type(identity[k]) is str and identity[k]
                                                 for k in ('session','task','operation')))
        last = 0
        seen = set()
        for packet, expected in ((source,'source'),(worker,'worker'),(audit,'audit')):
            s, a = packet['sent_ns'], packet['arrived_ns']
            req, out = packet['request'], packet['reply']
            need(packet['peer']==expected and integer(s) and integer(a)
                 and last<=s<=a<tick<s+ttl)
            need(all(type(obj[k])==type(identity[k]) and obj[k]==identity[k]
                     for k in IDENTITY for obj in (req,out)))
            need(type(req['nonce']) is str and req['nonce'] and req['nonce']==out['nonce']
                 and req['nonce'] not in seen)
            seen.add(req['nonce'])
            last = a
        page, used, verified = (c['reply'] for c in (source,worker,audit))
        rows, granted = page['rows'], page['grant']
        need(integer(granted) and granted in (0,1))
        for table in (rows,worker['request']['rows'],used['rows']):
            need(type(table) is list and len(table)==2 and all(
                type(row) is list and len(row)==2 and all(integer(v) for v in row) for row in table))
            need(table==rows)
        need(all(integer(used[k]) and integer(verified[k]) and used[k]==verified[k]
                 for k in ('key','value','hit','stored')))
        need(verified['stored']==verified['value'])
        choices = sorted(int(a!=granted) + 2*int(b!=granted)
                         for a in range(2) for b in range(2)
                         if rows[a][0]==used['key'] and rows[b][1]==used['value'])
        need(choices)
        return choices
    except (AttributeError,KeyError,IndexError,TypeError,ValueError):
        return list(FOUR)


def decide(identity, source, worker, audit, tick, ttl, authorized_product):
    masks = infer(identity, source, worker, audit, tick, ttl)
    # This experiment uses synthetic deliveries. No controller receives an action.
    match = False
    try:
        actual = (audit['reply']['hit'], audit['reply']['stored'])
        match = all(type(x) is int for x in actual) and actual == authorized_product
    except (KeyError,TypeError):
        pass
    return dict(masks=masks, phases=list(PURPOSE),
                forced=PURPOSE[masks[0]] if len(masks)==1 and masks[0]<3 else None,
                allow=dict(open=True,visible=0 in masks,strict=masks==[0],rule=match))
