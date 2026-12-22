"""An explicitly closed, two-row product model, independent of the SQL executor."""
from .task_field_trace import (PHASES, allowed, check, coordinate, describe, predict)

RULES = ('open','complete','two','agree','priority')


def possible(table,row):
    base = row['draft']
    probes = row['probes']
    check(type(base) is int and type(row['reset']) is int and base==row['reset'])
    check(type(probes) is list and len(probes)==len(table) and probes.count(None)<=1
          and all(v is None or type(v) is int for v in probes))
    choices = []
    for i,(slot,phase,z,y) in enumerate(table):
        if (z==base and all(v is None or v==(y if j==i else base) for j,v in enumerate(probes))):
            choices.append((slot,phase))
    # Do not use knowledge about *which* observation was dropped to infer the row.
    if (sum(entry[2]==base for entry in table)>1 and
            not any(v is not None and v!=base for v in probes)):
        return []
    return choices


def estimate(info,tick,ttl):
    base = predict(info,tick,ttl)
    results = []
    for row,raw in zip(info['rows'],base,strict=True):
        result = dict(open=raw['open'],complete=raw['dual'])
        result.update({k:raw['open'] for k in RULES[2:]})
        if len(raw['open'])==len(PHASES):
            results.append(result)
            continue
        try:
            choices = possible(describe(info['reply']),row)
            if len(choices)==1:
                slot,q = choices[0]
                docs = [(name,row[name]) for name in ('order','recipient','mandate')]
                for k,selected in [('two',docs[:2]),('agree',docs),('priority',docs[2:])]:
                    if any(doc is None for name,doc in selected):
                        continue
                    grant = allowed(selected,coordinate(info,row),info['begin']+ttl,
                                    row['sent'],info['cut'],tick)
                    if grant is not None:
                        result[k] = ['q0' if slot==grant else q]
        except (ValueError,TypeError,KeyError,IndexError):
            pass
        results.append(result)
    return results


def update(info,changes,cut,previous):
    check(len(changes)==len(info['rows'])==2)
    rows = []
    for old,new in zip(info['rows'],changes):
        check(set(new)=={'draft','reset','drafted','tested','probes','echo'}
              and previous<new['drafted']<new['tested']<cut
              and new['echo']==coordinate(info,old))
        rows.append(dict(old,**new))
    return dict(info,rows=rows,cut=cut)


def consume(packet,key,round_id,begin,stamp,ttl):
    if (packet['round']!=round_id or packet['id']!=key or
            not begin<packet['tick']<=packet['issued']<=stamp<begin+ttl):
        return {k:list(PHASES) for k in RULES}
    return packet['answers']
