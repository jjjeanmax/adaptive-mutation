"""Source-free regression on the untouched delivery condition only."""
from pathlib import Path
import json
import sys
import capture281f as prev
from capture281f import base,a,f,HERE,check,verify_or_write
from phase_consumer_revision import ConsumerEstimate

DEST = HERE/'no_source283.json'
MODEL = a.LAB/'phase_consumer_revision.py'


def run(root):
    check(a.c.digest(prev.DEST)=='971ef5392212fa2fbabda0362d3247ccc9b4bb6bb7f7c68e34e405d89194e0dc')
    prior = json.loads(prev.DEST.read_bytes())['records']
    old = json.loads(base.DEST.read_bytes())['records']
    setup = f.model()
    agreement = []
    for i,rec in enumerate(a.ARCH.m.source(root)):
        key = f'{i}/clean'
        expected = prev.unpack(prior[key], old[key])
        adapter = ConsumerEstimate(*setup)
        forecasts = []
        stream = base.archive(rec,i,'clean')
        for at,q,receipts,notice,change,batch in stream:
            out = adapter.observe(at,q,receipts,notes=batch,notice=notice,change=change)
            check(out.use==3 and out.phases==out.original.possible)
            forecasts.append(out.original)
            result,witness,size,verified = next(stream)
            adapter.close(result,witness,size=size,access_source=verified)
            check(not adapter.broken)
        check(tuple(map(bytes,zip(*forecasts)))==expected)
        agreement.append(len(forecasts))
    check(len(agreement)==12 and sum(agreement)==6088)
    return dict(pins={p.name:a.c.digest(p) for p in (MODEL,Path(__file__),prev.DEST)},
                all_three_match=agreement)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,run(Path(sys.argv[1])),len(sys.argv)==3))
