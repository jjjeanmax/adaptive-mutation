"""Only closed service results. Fit grouped outcome bits, never the handler."""
from pathlib import Path
import json
import sys

import format261b as fit
from format261b import a, require

DEST = a.HERE/'format262.json'
VERBS = ('GET','POST')


def extend_rules(rules,train,validation):
    extended = dict(rules)
    sizes = {size for method,size in train if method in VERBS}
    for size in sorted(sizes):
        bits = set()
        for part in (train,validation):
            groups = [part.get((method,size)) for method in VERBS]
            if any(not g or len(g[1])<fit.MIN_FAMILIES or len(g[2])!=1 for g in groups):
                break
            if sum(g[0] for g in groups)<fit.MIN_RECORDS:
                break
            for g in groups:
                bits.update(g[2])
        else:
            if len(bits)==1:
                for method in VERBS:
                    extended.setdefault((method,size),(next(iter(bits)),fit.UNKNOWN))
    return extended


def build(folder):
    parts = []
    for part in fit.FIT:
        stats = fit.summarize(fit.records(a.source(folder,part),training=True))
        require(sum(x[0] for x in stats.values())==a.N[part])
        parts.append(stats)
    basic = fit.table()
    require(fit.validate_rules(fit.learn(*parts))==basic)
    extra = {k:v for k,v in extend_rules(basic,*parts).items() if k not in basic}
    rows = []
    for (method,size),(bit,kind) in sorted(extra.items()):
        require(not kind)
        rows.append(dict(method=method,size=size,ok=bit,
                         support=[[[g[0],len(g[1])] for g in (p[(v,size)] for v in VERBS)]
                                  for p in parts]))
    checks = {part:fit.compare(fit.records(a.source(folder,part),training=False),extra)
              for part in a.PARTS}
    files = (Path(__file__),Path(fit.__file__),fit.DEST,a.HERE/'PLAN262.md')
    return dict(pins={f.name:a.pin(f.read_bytes().replace(b'\r\n',b'\n')) for f in files},
                sources=fit.sources(),verbs=list(VERBS),partitions=list(fit.FIT),
                rows=rows,additional=checks)


def table():
    data = json.loads(DEST.read_bytes())
    rules = fit.table()
    for r in data['rows']:
        key = r['method'],r['size']
        fit.check_fields(*key,r['ok'],fit.UNKNOWN)
        require(key not in rules and data['verbs']==list(VERBS))
        rules[key] = r['ok'],fit.UNKNOWN
    return rules


if __name__=='__main__':
    require(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(a.verify_or_write(DEST,build(Path(sys.argv[1])),len(sys.argv)==3))
    print(len(table()))
