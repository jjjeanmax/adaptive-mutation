"""Compile the time-dependent part of the passive continuity observer.

This keeps the complete reserve, history and chosen outputs of the original
model. Only closed evidence can populate a schedule for later requests.
"""
from phase_request_continuity import Forecast, Observer as Baseline
from phase_request_history import ALL, LIMIT


def compile_pair(pair, method, recent, limits):
    visible, reserve = pair
    bit = reserve
    if visible == 1 and reserve != 1 and all(r.supports_quiet() for r in recent):
        bit = 1
    fresh = Forecast(reserve, bit, bit)
    if bit == 1 or bit.bit_count() != 1:
        return visible, fresh, fresh, ()
    # age(t,m) >= bound iff method m matches and start+bound <= t <= end+LIMIT.
    # A single feasible ordering suffices to widen the chosen set.
    bound = limits[bit.bit_length()-2]
    spans = tuple((r.start+bound, r.end+LIMIT) for r in recent
                  if method == r.method and r.start+bound <= r.end+LIMIT)
    old = Forecast(reserve, bit, bit | 1 | ((bit << 1) & ALL))
    return visible, fresh, old, spans


class Observer(Baseline):
    """Same API, validation, preparation limits and direct fallback as continuity."""

    def _estimate(self, item):
        req, name, obj, method = item.query
        table = self.ready.get(name)
        if table is None or req in self.missing:
            return super()._estimate(item)
        row = table.get(item.service)
        if row is None:
            options = table[None][None]
        else:
            options = row.get(obj)
            if options is None:
                options = row[-1 if (item.service, obj) in self.objects[name] else None]
        visible, fresh, old, spans = options[method == 'POST']
        self.votes[req] = visible
        tick = self.last
        for start, end in spans:
            if start <= tick <= end:
                return old
        return fresh

    def finish(self, links):
        if not super().finish(links):
            return False
        # The parent rebuilt these tables using the new links. Other lineages
        # retain their original prepared schedules until they advance.
        for name in {link.after for link in links}:
            table = self.ready.get(name)
            if table is None:
                continue
            recent = self.recent[name]
            for row in table.values():
                for obj, pairs in row.items():
                    row[obj] = tuple(compile_pair(pair, method, recent, self.limits)
                                     for pair, method in zip(pairs, ('GET', 'POST'), strict=True))
        return True
