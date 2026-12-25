"""Prepare all small sets of equally possible past server orders.

No additional features or labels. Larger sets retain exact on-demand
evaluation. The owner enforces one ordered stream as in Receiver.
"""
from phase_request_recurrence import Receiver, prepare


class MultiReceiver(Receiver):
    def __init__(self, original, model):
        super().__init__(original, model, prepared=True)
        self.alternatives = {}

    def _stop(self):
        self.alternatives.clear()
        return super()._stop()

    def _estimate(self, item):
        before = item.query.before
        views = self.alternatives.get(before)
        if not views:
            return super()._estimate(item)
        repeated = (item.service, item.query.resource) in self.objects[before]
        result = 0
        for view in views:
            result |= view.get(item, repeated)
        return result

    def finish(self, links):
        pending = self.pending
        if not super().finish(links):
            return False
        for item in pending:
            self.alternatives.pop(item.query.before, None)
        for key in {link.after for link in links}:
            paths = self.paths.get(key, ())
            if 1 < len(paths) <= 4:
                self.alternatives[key] = tuple(prepare(self.fitted, path) for path in paths)
        return True
