"""Extra ceilings for an ideal source-side dispatch announcement."""
from capture442c import c,load,require
from score445 import score as replay
from phase_dispatch_context445 import RULES,features

EXTRAS = ('method','group','operation','route')


def detail(audit,opened,different):
    for name,extract in (('method',lambda e:e['method']),
                         ('group',lambda e:features((),c.operation(e))[1]),
                         ('operation',c.operation),
                         ('route',lambda e:(e['method'],e['path'],e['target']))):
        if extract(opened[0][2])==extract(opened[1][2]):
            audit[name+'_pairs'] += 1
            audit[name+'_distinct'] += different


def score(blocks,pins,smoke):
    doc = replay(blocks,pins,smoke,rules=RULES,detail=detail,extras=EXTRAS)
    if not smoke:
        control = load('results445.json')['groups']
        for name,versions in doc['groups'].items():
            for tag in ('reference','forecast','backoff'):
                require(versions[tag]==control[name][tag])
    return doc
