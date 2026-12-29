"""Online, event-ordered context on one verified single-flight generation."""
from itertools import islice

from phase_client_receipts import ReceiptHistory
from phase_lane_links import MS, check


def _elapsed(delta, exact):
    # Preserve milliseconds for the adjacent pair. Older spans use log2 bins.
    ms = delta // MS
    return ms if exact else ms.bit_length()


def ordered(history, at, method):
    """Oldest first in history. Current call has no result yet."""
    recent = list(islice(reversed(history), 16))
    if not recent:
        return None
    out = [method]
    next_start, next_method = at, method
    switches = unknown = denied = posts = missing = successful = 0
    for i in range(16):
        if i < len(recent):
            start, verb, status, finish = recent[i]
            exact = i == 0
            elapsed = _elapsed(next_start-start, exact)
            service = idle = -1
            if finish >= 0:
                service = _elapsed(finish-start, exact)
                idle = _elapsed(next_start-finish, exact)
            out.extend((verb, status, elapsed, service, idle))
            switches += verb >= 0 and next_method >= 0 and verb != next_method
            unknown += verb < 0
            missing += status < 0
            successful += status == 0
            denied += status == 1
            posts += verb == 1
            next_start, next_method = start, verb
        else:
            out.extend((-2,)*5)
        if i in (3,7,15):
            out.extend((switches, unknown, missing, successful, denied, posts))
    return out


class OrderedHistory(ReceiptHistory):
    """Owner must reset the instance on any change of binding or generation."""

    def _vector(self, at, method, methods):
        check(methods)
        return ordered(self.items, at, method)
