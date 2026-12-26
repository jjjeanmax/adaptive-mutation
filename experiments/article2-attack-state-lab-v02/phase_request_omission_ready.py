"""Compile leave-one-group-out checks at closure for fast passive delivery.

No lookup key depends on a phase label or on events from the next group.
Every lookup has a direct equivalent in phase_request_lazy. Overly large
tables fall back to that exact routine. All intervals are integer nanoseconds.
"""
from collections import defaultdict
from phase_request_history import ALL, LIMIT, Query
from phase_request_indexed import Observer as Indexed, resolve
from phase_request_lazy import Observer as Lazy
from phase_request_omission import flags, omit
from phase_request_ranges import Reading, forecast
from phase_request_visible_ready import MAX_CELLS, MAX_PAIRS


def schedule(backup, limits, states, row, options):
    # row.at is strictly more than LIMIT beyond every retained observation.
    bit = forecast(backup, limits, states, row, options)
    if bit == 1 or bit.bit_count() != 1:
        return None
    method = int(row.query.method == 'POST')
    age = limits[bit.bit_length()-2]
    spans = {(p.since+age, p.end+LIMIT) for p in states
             if p.tail and p.tail[-1].method == method and p.since+age <= p.end+LIMIT}
    return bit, tuple(sorted(spans))


def partition(paths, groups, counts, hidden):
    """Object equality classes for all three counterfactual histories."""
    if len(counts) > MAX_PAIRS or len(hidden) > MAX_CELLS:
        return None
    exact = defaultdict(set)
    hosts = set(hidden)
    for seen in paths:
        for path in seen:
            if path.first is not None:
                hosts.update((path.first, path.last))
            if path.tail:
                run = path.tail[-1]
                hosts.update(run.hosts)
                for host, obj in run.known:
                    exact[host].add(obj)
    # A formerly known object may become unknown on either deletion.
    for group in groups:
        for row in group.items():
            hosts.add(row.service)
            if row.query.resource is not None:
                exact[row.service].add(row.query.resource)
    other = {}
    for host, obj in counts:
        hosts.add(host)
        if obj not in exact[host]:
            other[host] = obj
    if 2*(len(hosts)+1)+len(other)+sum(map(len, exact.values())) > MAX_CELLS:
        return None
    rows = {None: (max(hosts, default=-1)+1, {None: 0})}
    for host in hosts:
        objects = {obj: obj for obj in exact[host]}
        if host in other:
            objects[-1] = other[host]
        fresh = 0
        while fresh in objects or (host,fresh) in counts:
            fresh += 1
        objects[None] = fresh
        rows[host] = host, objects
    return rows


def prepare(obs, name):
    recent = obs.closed_groups.get(name, ())
    hidden = obs.gap_counts.get(name)
    if not hidden or len(recent) < 2:
        return None
    paths = (obs.range_paths[name], omit(recent, 1), omit(recent, 0))
    if not all(paths):
        return None
    counts = obs.counts.get(name, {})
    rows = partition(paths, recent, counts, hidden)
    if rows is None:
        return None
    future = obs.last+LIMIT+1

    def compile_row(host, obj, method):
        row = Reading(Query('unused', name, obj, method), host, future)
        if obj is not None and (host,obj) in counts:
            repeat = (True,)
        elif host in hidden or (obj is None and any(h == host for h, _ in counts)):
            repeat = (False, True)
        else:
            repeat = (False,)
        first = schedule(obs.backup, obs.limits, paths[0], row, repeat)
        if not first:
            return None
        bit, spans = first
        for index in (1, 0):
            options = flags(row, counts, hidden, recent[index])
            check = schedule(obs.backup, obs.limits, paths[2-index], row, options)
            if not check or check[0] != bit:
                return None if index else (bit, spans, False)
            if index:
                spans = tuple(sorted(set(spans + check[1])))
            else:
                return bit, spans, check[1]

    table = {}
    for key, (host, classes) in rows.items():
        table[key] = {label: tuple(compile_row(host, obj, m) for m in ('GET','POST'))
                      for label, obj in (*classes.items(), ('hidden', None))}
    return table


class Observer(Lazy):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.checks = {}

    def _stop(self):
        self.checks.clear()
        return super()._stop()

    def _estimate(self, item):
        req, name, obj, method = item.query
        table = self.checks.get(name)
        if table is None:
            return super()._estimate(item)
        prior = Indexed._estimate(self, item)[2]
        same = (prior,)*3
        if prior != ALL:
            return same
        if req in self.missing:
            hint = self.hints.get(req)
            if hint is None:
                return same
            host, method, label = hint.service, hint.method, 'hidden'
        else:
            host, label = item.service, obj
        row = table.get(host, table[None])
        if label not in row:
            label = -1 if (host, obj) in self.counts.get(name, {}) else None
        plan = row[label][method == 'POST']
        if not plan:
            return same
        bit, spans, both = plan
        if resolve((bit, spans), self.last) == ALL:
            return same
        return prior, bit, ALL if both is False else resolve((bit, both), self.last)

    def finish(self, links):
        pending = self.pending
        if not super().finish(links):
            return False
        for call in pending:
            self.checks.pop(call.query.before, None)
        for name in {link.after for link in links}:
            if name in self.range_paths:
                self.checks[name] = prepare(self, name)
        return True
