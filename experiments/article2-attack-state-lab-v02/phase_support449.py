"""Switch by empirical support at the start of a serial client history."""
from phase_lane_target448 import OPS


def context(history, op):
    if op not in tuple(OPS):
        raise ValueError("unrecognized operation")
    return len(history)>3, tuple((k,c) for k,c,*_ in history[-3:]), op


class Support:
    def __init__(self, examples):
        # Only the operation and status columns are read.
        keys = set()
        for line in examples:
            for j,row in enumerate(line):
                keys.add(context(line[max(0,j-4):j],row[0]))
        if not keys:
            raise ValueError("empty reference set")
        self.strict = frozenset(keys)
        self.loose = frozenset(k[1:] for k in keys)

    def issue(self, history, op, short, augmented):
        if any(type(x) is not int or not 1<=x<=63 for x in (short,augmented)):
            raise ValueError("invalid phase set")
        key = context(history,op)
        fallback = augmented if short==63 else short
        loose = fallback if key[1:] in self.loose else augmented
        strict = fallback if key in self.strict else augmented
        return fallback, loose, strict
