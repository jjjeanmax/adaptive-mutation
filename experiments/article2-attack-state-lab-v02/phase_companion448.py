"""One-pass readouts when two receipts may be addressed in either order."""
POLICIES = ("paired", "carry", "guard", "ratio", "together", "all_close")


def plausible(scores):
    """Include competitors within a twofold score ratio, retaining ties."""
    units = [round(x*10**10) for x in scores]
    if len(units) != 6 or min(units) < 0 or abs(sum(units)-10**10) > 6:
        raise ValueError("invalid phase scores")
    return sum(1 << q for q, x in enumerate(units) if 2*x >= max(units))


class Companion:
    """Previous conditional forecasts expire on every client completion."""
    def __init__(self):
        self.previous = None

    def returned(self):
        self.previous = None

    def issue(self, paired, close, mass):
        if not all(len(pair) == 2 for pair in (paired, close, mass)):
            raise ValueError("two conditional lanes required")
        p = self.previous
        for j, (a, b, d) in enumerate(zip(paired, close, mass, strict=True)):
            if (any(type(x) is not int or not 0 <= x < 64 for x in (a,b,d))
                    or not (bool(a) == bool(b) == bool(d))
                    or a & b != a or a & d != a):
                raise ValueError("inconsistent phase sets")
            if p is not None and not (a and p[0][j]):
                raise ValueError("invalid consecutive observations")
        if not any(paired):
            raise ValueError("no possible lane")
        if p is not None and self.double:
            raise ValueError("more than two observations without a completion")
        self.double = p is not None
        self.previous = (tuple(paired), tuple(close))

        def add(a, k):
            return tuple(x | y for x,y in zip(a,p[k],strict=True)) if p else tuple(a)

        carry = add(paired, 0)
        return (tuple(paired), carry, tuple(mass) if p else tuple(paired),
                tuple(close), add(close, 0), add(close, 1))
