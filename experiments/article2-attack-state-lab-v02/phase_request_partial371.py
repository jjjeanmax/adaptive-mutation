"""One completed recipient-side transition, before the next chunk.

Returns a two-function description only, never a six-phase decision.
Call after commit. The same value is only a prediction of the next use
under an explicit stability assumption.
"""
from phase_request_lineage371 import Change, observed_change


def partial_use(generation, event):
    if type(generation) is not bytes or not generation:
        raise ValueError('missing task instance')
    if event is None:
        return 9
    if type(event) is not tuple or len(event) != 3:
        raise ValueError('malformed observation')
    task,old,new = event
    if type(task) is not bytes or task != generation:
        return 9
    change = observed_change(old,new)
    return {Change.SETTLED: 1, Change.EXTENDED: 8}.get(change,9)
