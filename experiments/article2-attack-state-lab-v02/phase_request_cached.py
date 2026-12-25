"""Bounded preparation of possible continuations for one trusted stream.

A cache entry is a function of one complete structural history. Whether
the requested object was seen is still evaluated for the current lineage.
Never retain a cache across restarts, invalid groups or model changes.
"""
from functools import lru_cache, partial
from types import MappingProxyType

from phase_request_recurrence import ALL, Choices, Receiver, prepare


def _frozen(model, history):
    variants = prepare(model, history)
    return Choices(MappingProxyType({h: MappingProxyType(d)
                                     for h, d in variants.services.items()}),
                   MappingProxyType(variants.other))


class CachedReceiver(Receiver):
    """Reuse exact computations. Fall back to the full union at ties."""

    def __init__(self, original, model):
        super().__init__(original, model)
        self._cached = lru_cache(maxsize=256)(partial(_frozen, model))

    def _stop(self):
        self._cached.cache_clear()
        return super()._stop()

    def finish(self, links):
        # The parent validates rotations, removes retired keys and keeps the
        # exact histories. Its own preparation is disabled (empty is None).
        if not super().finish(links):
            return False
        for key in {link.after for link in links}:
            paths = self.paths.get(key)
            if paths:
                self.ready[key] = self._cached(next(iter(paths))) if len(paths) == 1 else None
        return True

    def cache_info(self):
        return self._cached.cache_info()
