"""Resynchronise a finite history using an upstream per-task ordinal."""
from phase_request_graph402 import ALL
from phase_short_memory424 import ShortMemory


class Recovery:
    """One known serial task, issued ordinals start at zero.

    Ordinals must precede any loss. A gap is distinct from a new root.
    An observed completion without a status can use the missing-code model.
    """

    def __init__(self, model):
        if not isinstance(model, ShortMemory):
            raise TypeError('short memory required')
        self._model = model
        self._cursor = model.cursor()
        self._offset = 0

    def issue(self, number, op):
        previous = self._cursor
        expected = self._offset + previous.next
        if type(number) is not int or number < expected or previous.pending is not None:
            raise ValueError('bad ordinal or outstanding operation')
        gap = number > expected
        cursor = self._model.cursor() if gap else previous
        mask = cursor.issue(cursor.next, op)
        if gap:
            self._cursor = cursor
            self._offset = number
        if self._offset and cursor.next < self._model.depth:
            return ALL
        return mask

    def finish(self, status):
        self._cursor.finish(status)
