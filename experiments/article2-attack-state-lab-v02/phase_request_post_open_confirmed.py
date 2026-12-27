"""Conservative variant for passive observations. No transfer on an unconfirmed POST."""
import phase_request_post_open as original
from phase_request_handler_history import FORWARD


def confirmed(method, event, status):
    if method == 'POST' and original.valid(event) and event.kind == FORWARD:
        return type(status) is int and 200 <= status < 300
    return True


def record(trail, method, event, status):
    if not confirmed(method, event, status):
        return None
    return original.record(trail, method, event, status)


class Attempt(original.Attempt):
    def closed(self, at, group):
        # A failed or unobserved transfer breaks this trail. Do not equate it
        # with a successful transfer or with the absence of an attempt.
        if len(group) == 1 and not confirmed(*group[0]):
            group = ()
        super().closed(at, group)
