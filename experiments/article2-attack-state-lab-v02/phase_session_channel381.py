"""381. Causal session-key baselines. No assertion of role or authorization.

Feed one complete observed second per ingest, after making all predictions
for it. A dropped or unrelated second is not an observation of this channel.
"""
from typing import NamedTuple


class ChannelChoice(NamedTuple):
    previous: str | None
    repeated: str | None


_NONE = ChannelChoice(None, None)


def _text(s):
    return type(s) is str and bool(s.strip())


def _source(actor, channel):
    if not _text(actor) or actor == "system" or not _text(channel):
        raise ValueError("invalid actor or channel")
    return actor, channel


class ChannelHistory:
    """Keep the last observed key and its repeat bit per (actor, channel).

    An ordinary first sighting can start an implicit history (generation -1).
    A self-login establishes a new generation named by its second. None
    blocks all sightings of a closed key until a later explicit self-login.
    Generation checks invalidate other channels without scanning them.
    """
    def __init__(self):
        self._through = -1
        self._generation = {}
        self._last = {}

    def _check(self, stamp):
        if type(stamp) is not int or stamp <= self._through:
            raise ValueError("expected a strictly later integer second")

    def predict(self, stamp, actor, channel):
        self._check(stamp)
        last = self._last.get(_source(actor, channel))
        if last is None:
            return _NONE
        key, generation, repeated = last
        if self._generation.get((actor, key), -1) != generation:
            return _NONE
        return ChannelChoice(key, key if repeated else None)

    def ingest(self, stamp, events):
        self._check(stamp)
        # Stage a whole second before mutating state. Even a subsequently
        # closed candidate counts toward a tie in this second.
        unique = {}
        opened, closed = set(), set()
        for actor, key, act, other, channel in events:
            source = _source(actor, channel)
            if not _text(key) or not _text(act) or type(other) is not bool:
                raise ValueError("invalid session event")
            unique[source] = key if unique.get(source, key) == key else None
            if act == "log_in" and not other:
                opened.add((actor, key, channel))
            if act in ("log_out", "close_session") and not other:
                closed.add((actor, key))

        for actor, key, _ in opened:
            self._generation[actor, key] = stamp
        # An unordered open/close conflict cannot establish a live generation.
        for pair in closed:
            self._generation[pair] = None
        for source, key in unique.items():
            actor, channel = source
            gen = self._generation.get((actor, key), -1)
            # A sighting in another channel tied with a login may precede it.
            if (key is None or gen is None or
                    (gen == stamp and (actor, key, channel) not in opened)):
                self._last.pop(source, None)
                continue
            prior = self._last.get(source)
            repeated = prior is not None and prior[0] == key and prior[1] == gen
            self._last[source] = key, gen, repeated
        self._through = stamp
