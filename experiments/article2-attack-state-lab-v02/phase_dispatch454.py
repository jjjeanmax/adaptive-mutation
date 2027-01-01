"""Compile training prefixes into an eight-way dispatch table before deployment."""
from types import MappingProxyType
from phase_channel454 import Frame, Watcher, ALL, BASE
from phase_request_graph402 import OPS


class Dispatch:
    def __init__(self, frozen):
        self.model = frozen
        histories = {h for k,h,_ in frozen.table if k == 'exact' and safe(h)}
        self.rows = MappingProxyType({
            h: MappingProxyType({op:frozen.issue(h,h,op)[BASE] for op in sorted(OPS)})
            for h in sorted(histories)
        })


class Early(Watcher):
    """Fast path for an exact, previously compiled suffix, else normal checks."""
    def __init__(self, channel, table):
        super().__init__(channel,table.model)
        self.rows = table.rows
        self.fast = 0

    def issue(self, frame):
        if self.failed or frame is None:
            return ALL
        if (type(frame) is Frame and frame.channel is self.channel
                and type(frame.index) is int and frame.index > self.last
                and type(frame.operation) is str and frame.operation in OPS
                and type(frame.tail) is tuple and len(frame.tail)==min(3,frame.index)
                and safe(frame.tail)):
            h = frame.tail
            compiled = self.rows.get(h)
            if compiled is not None:
                low = frame.index-len(h)
                for k,v in self.known.items():
                    if k>=low and v!=h[k-low]:
                        self.failed = True
                        return ALL
                self.last = frame.index
                self.current = frame
                self.known = dict(enumerate(h,low))
                self.fast += 1
                return compiled[frame.operation]
        return super().issue(frame)


def safe(h):
    for x in h:
        if (type(x) is not tuple or len(x)!=2 or type(x[0]) is not str
                or type(x[1]) is not int):
            return False
    return True
