"""Second implementation. Recover flags from receipt prefixes, without the live filter."""
from choose111 import select as previous


def marks(events, count):
    processed = []
    pos = 0
    flags = []
    for tick in range(4,4+count):
        end = tick*50_000_000
        while pos < len(events) and events[pos]['received_s'] < tick/20:
            e = events[pos]
            pos += 1
            name = e['source']
            if name == 'http' and e['status'] == 200:
                name = e['method']
            processed.append((round(e['occurred_s']*1_000_000_000), name))
        processed = [item for item in processed if item[0] >= end-250_000_000]
        history = sorted(processed, key=lambda x:x[0])
        value = 0
        for j in range(len(history)-1,1,-1):
            t = history[j][0]
            if end-t > 200_000_000:
                break
            block = history[j-2:j+1]
            if t-block[0][0] > 3_000_000 or [x[1] for x in block] != ['GET','flow','GET']:
                continue
            if any(name == 'POST' and t-ts <= 20_000_000 for ts,name in history[:j-2]):
                continue
            value = 2 if end-t <= 100_000_000 else 1
            break
        flags.append(value)
    return flags


def selector(flags):
    def select(log, i, mode):
        if mode in ('agree','confirm','watch5','repeated'):
            return previous(log,i,mode)
        if mode not in ('dispute','prompt','pulse'):
            raise ValueError('unknown rule')
        j, q = previous(log,i,'confirm')
        initial = log[i]
        if (mode != 'dispute' and j > i and flags[i] == 2 and initial[22] >= 500_000
                and min(initial[3:5]) >= 5):
            return i, 5
        if (mode != 'prompt' and flags[j] and q in (0,4)
                and log[j][4] == 6 and log[j][22] >= 50_000):
            return j, 6
        return j, q
    return select
