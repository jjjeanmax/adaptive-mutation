"""Trace use of a field in a two-row service response. Diagnostic only.

The observer receives neither SQL expressions nor a chosen row. A disagreement
with a grant does not establish an incident. Only the closed laboratory
interpretation 'dual' is scored against the assigned alternatives.
"""
from .relation import PHASES
from .task_service import match

RULES = ('open','value','effect','dual')
ZONES = {'outside':('edge',True),'inside':('store',False),'peer':('other',False),
         'store':('store',False)}


def coordinate(info,r):
    return [info['sid'],info['epoch'],r['task'],r['tx'],r['actor']]


def check(test):
    if not test:
        raise ValueError('inconsistent observation')


def describe(reply):
    field,src = reply['field'],reply['src']
    xs = reply['cells']
    replacements = reply['replace']
    check(type(xs) is list and type(replacements) is list and
          len(xs)==len(replacements) and
          all(type(x) is int and x>=0 for x in xs+replacements))
    if field=='content':
        check(src=='inside' and len(xs)==4)
        mapping = dict(reply['directory'])
        check(len(mapping)==len(reply['directory']) and set(mapping)==set(xs[::2]+replacements[::2]))
        # Querying by key and retaining the body are different downstream uses.
        def translate(i,x):
            return (mapping[x],'q3') if i%2==0 else (x,'q5')
    else:
        check(len(xs)==2 and not reply['directory'])
        channel = 'local' if field=='channel' else None
        call = (src,'store',channel)
        access = bool(xs[0]) if field=='access' else None
        names = ('item',) if field=='items' else None
        phase, = match({'r':(*call,(field,))},{'r':(*call,names,access)},ZONES)
        def translate(i,x):
            return x,phase
    width = len(xs)//2
    table = []
    for i,(x,y) in enumerate(zip(xs,replacements)):
        z,phase = translate(i,x)
        changed,_ = translate(i,y)
        check(x!=y and z!=changed)
        table.append((i//width,phase,z,changed))
    return table


def locate(table,row):
    """Match the value, then require exactly one measured dependency."""
    base,reset = row['draft'],row['reset']
    check(type(base) is int and type(reset) is int and base==reset)
    values = [(slot,q) for slot,q,z,_ in table if z==base]
    probes = row['probes']
    if (type(probes) is not list or len(probes)!=len(table) or
            any(type(x) is not int for x in probes)):
        return values,[]
    effects = [(slot,q) for i,(slot,q,z,y) in enumerate(table) if z==base and
               probes[i]==y and all(j==i or v==base for j,v in enumerate(probes))]
    return values,effects


def allowed(docs,key,deadline,sent,cut,tick):
    votes = set()
    for source,doc in docs:
        if doc is None:
            continue
        if not (type(doc) is dict and doc.get('source')==source and doc.get('id')==key and
                type(doc.get('slot')) is int and doc['slot'] in (0,1) and
                all(type(doc.get(k)) is int for k in ('issued','seen','end')) and
                0<doc['issued']<=sent<=doc['seen']<cut<tick<doc['end']==deadline):
            return None
        votes.add(doc['slot'])
    return next(iter(votes)) if len(votes)==1 else None


def predict(info,tick,ttl):
    """Evaluate the same prefix for each policy, with no scheduler or future input."""
    fallback = {k:list(PHASES) for k in RULES}
    rows = info['rows']
    try:
        begin,cut = info['begin'],info['cut']
        deadline = begin+ttl
        check(all(type(t) is int for t in (begin,cut,tick,ttl)) and 0<begin<cut<tick<deadline)
        check(len(rows)==2 and len(info['tasks'])==2)
        for k in ('task','tx','actor'):
            check(len({r[k] for r in rows if type(r[k]) is str and r[k]})==2)
        check([r['task'] for r in rows]==info['tasks'])
        table = describe(info['reply'])
    except (KeyError,TypeError,IndexError,ValueError):
        return [fallback.copy() for _ in rows]
    results = []
    for r in rows:
        try:
            key = coordinate(info,r)
            check(r['echo']==key and
                  begin<r['sent']<r['ready']<r['delivered']<r['drafted']<r['tested']<cut)
            values,effects = locate(table,r)
            options = ['q0',*sorted({q for _,q,_,_ in table})]
            inferred = effects if effects else values
            # The options with a positive incident interpretation remain possible
            # even if this particular operation conforms to its assignment.
            if inferred:
                options = ['q0',*sorted({q for _,q in inferred})]
            docs = [('order',r['order']),('recipient',r['recipient'])]
            one = allowed(docs[:1],key,deadline,r['sent'],cut,tick)
            both = allowed(docs,key,deadline,r['sent'],cut,tick)
            def classify(matches,grant,default):
                if grant is None or len(matches)!=1:
                    return default
                slot,q = matches[0]
                return ['q0' if slot==grant else q]
            value_options = ['q0',*sorted({q for _,q,_,_ in table})]
            results.append(dict(open=options,value=classify(values,one,value_options),
                                effect=classify(effects,one,options),dual=classify(effects,both,options)))
        except (KeyError,IndexError,TypeError,ValueError):
            results.append(fallback.copy())
    return results


def accept(packet,identity,begin,stamp,ttl):
    if (packet['id']!=identity or not begin<packet['tick']<=packet['issued']<=stamp<begin+ttl):
        return {k:list(PHASES) for k in RULES}
    return packet['answers']
