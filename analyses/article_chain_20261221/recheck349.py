"""One thread, no timing. Replay all R08B records with both compiled estimators."""
from collections import Counter
import json
from hashlib import sha256
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import time344 as ref
from time344 import r, g, check
import phase_request_partial_index as p
import phase_request_automaton as a

OUT = HERE/'recheck349.json'


class Shared:
    def __init__(self, base):
        self.exact = a.Stream(base)
        self.index = p.FastProjection(base.base)
        self.fallback = 0

    def issue(self, method, subtype):
        row = self.exact
        if row.remaining:
            self.fallback += 1
            expected = self.index(a.m.choices(method, subtype),row._history)
            mask = row.issue(method, subtype)
            check(mask==expected)
            return mask
        return row.issue(method, subtype)

    def finish(self, status, *, confirmed=None):
        self.exact.finish(status, confirmed=confirmed)


class Adapter:
    def __init__(self, base):
        self.trace = []
        self.base = base

    def stream(self):
        st = Shared(self.base)
        self.trace.append(st)
        return st


def run():
    source = g.OUT.read_bytes()
    check(sha256(source).hexdigest()==json.loads((HERE/'seal344.json').read_bytes())['sha256'])
    rows = json.loads(zlib.decompress(source))
    check(rows['pins']==g.pins())
    r.cap.audit.provenance(r.ROOT)
    examples = list(g.c.c.training())
    check(len(examples)==672 and sum(map(len,examples))==167974)
    model = a.Compiled(examples[:144], examples[144:])
    tally = Counter()
    for i, record in enumerate(r.cap.a.ARCH.m.source(r.ROOT)):
        for mode, archive in zip(r.cap.MODES, rows['records'][i], strict=True):
            model.base._lookup.cache_clear()
            interface = Adapter(model)
            reader = r.split.Split(lambda:ref.Compatible(interface))
            frames = g.inputs(record, i, mode)
            target = bytes.fromhex(archive)[1::4]
            forecast = bytearray()
            for event, op in frames:
                forecast.append(reader.issue(event,subtype=op))
                grants, reply = next(frames)
                ok = reader.finish(event[1].token,authorizations=grants,ordinary=reply)
                check(ok or reader.failed or reader.stop_all)
            check(bytes(forecast)==target)
            tally.update(groups=1,positions=len(target),
                         fallback=sum(st.fallback for st in interface.trace),
                         full_positions=len(target) if i in ref.FULL else 0)
    check(tally['groups']==12*49 and tally['full_positions']==113239)
    return tally


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    raw = (json.dumps(run(),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    check(raw==OUT.read_bytes())
    print(raw.decode())
