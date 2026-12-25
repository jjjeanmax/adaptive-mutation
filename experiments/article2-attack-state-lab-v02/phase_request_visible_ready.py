"""Prepare equality classes for the passive three-output observer after closure."""
from collections import defaultdict

from phase_request_history import Query
from phase_request_series import Intake
from phase_request_visible import Receiver, Estimate

MAX_PAIRS = 512
MAX_CELLS = 64


def include(history, relevant):
    for run in history.state.tail:
        for host, obj in run.resources:
            relevant[host].add(obj)


class Prepared(Receiver):
    """Reuse a table only for the last closed group of its server lineage."""

    def __init__(self, original, model):
        super().__init__(original, model)
        self.ready = {}

    def _stop(self):
        self.ready.clear()
        return super()._stop()

    def _estimate(self, item):
        if item.query.request in self.missing:
            return Estimate()
        name = item.query.before
        table = self.ready.get(name)
        if table is None:
            return super()._estimate(item)
        host = item.service
        obj = item.query.resource
        if host not in table:
            pair = table[None][None]
        else:
            row = table[host]
            if obj in row:
                pair = row[obj]
            else:
                pair = row[-1 if (host, obj) in self.objects[name] else None]
        return pair[item.query.method == 'POST']

    def _prepare(self, name):
        objects = self.objects[name]
        if len(objects) > MAX_PAIRS:
            return None
        # Hosts are never pooled if previously observed. Otherwise even the
        # first-diversity check or a method boundary could differ.
        relevant = defaultdict(set)
        for tail in self.paths[name]:
            include(tail.history, relevant)
        for window in self.windows[name]:
            include(window.prefix, relevant)
            for item in window.last:
                relevant[item.service].add(item.query.resource)
        examples = {}
        for host, obj in objects:
            if obj not in relevant[host]:
                examples[host] = obj
        if 1 + len(examples) + sum(1+len(items) for items in relevant.values()) > MAX_CELLS:
            return None
        infer = super()._estimate

        def answers(host, obj):
            return tuple(infer(Intake(Query('sample', name, obj, method), host))
                         for method in ('GET', 'POST'))

        table = {None: {None: answers(max(relevant, default=-1)+1, 0)}}
        for host, items in relevant.items():
            row = {obj: answers(host, obj) for obj in items}
            # A resource outside these sets can affect only recurrence.
            # It cannot be the specific last copy removed by the check.
            if host in examples:
                row[-1] = answers(host, examples[host])
            fresh = 0
            while (host, fresh) in objects:
                fresh += 1
            row[None] = answers(host, fresh)
            table[host] = row
        return table

    def finish(self, links):
        pending = self.pending
        if not super().finish(links):
            return False
        for item in pending:
            self.ready.pop(item.query.before, None)
        for name in {link.after for link in links}:
            if name in self.paths:
                self.ready[name] = self._prepare(name)
        return True
