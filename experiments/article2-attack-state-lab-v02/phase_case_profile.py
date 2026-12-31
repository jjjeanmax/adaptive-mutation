"""Case-level triage from the first observed bucket. Never authorizes an action.

The input contains no case IDs, timestamps, organization keys or verdicts.
Case labels are an offline supervision source, not a phase label for a task.
"""
from dataclasses import dataclass
from math import fsum


LABELS = ("TruePositive", "BenignPositive", "FalsePositive")
METHODS = ("prior", "category", "detector", "pair", "full", "no_detector",
           "types_only", "silent_loss", "known_loss")
MASS = 20.0


@dataclass(frozen=True, slots=True)
class Alert:
    category: str | None
    detector: str | None
    profile: tuple[tuple[str, str], ...]

    def __post_init__(self):
        if any(s is not None and (type(s) is not str or not s.strip())
               for s in (self.category, self.detector)):
            raise ValueError("invalid signal")
        if type(self.profile) is not tuple or any(
                type(key) is not tuple or len(key) != 2 or
                not all(type(v) is str and v.strip() for v in key)
                for key in self.profile):
            raise ValueError("invalid evidence")
        if tuple(sorted(set(self.profile))) != self.profile:
            raise ValueError("a profile must be a sorted set of complete pairs")

    def keys(self):
        c, d, p = self.category, self.detector, self.profile
        pair = (c, d) if c and d else None
        return (c, d, pair, (c, d, p) if pair and p else None,
                (c, p) if c and p else None,
                (c, d, tuple(sorted({key[0] for key in p}))) if pair and p else None)


class ProfileFit:
    def __init__(self):
        self._totals = [0, 0, 0]
        self._counts = [{} for _ in range(6)]

    def add(self, alerts, grade):
        """One unit of supervision per incident, independent of evidence count."""
        group = tuple(alerts)
        if not group or not all(isinstance(a, Alert) for a in group):
            raise ValueError("empty or invalid first event group")
        index = LABELS.index(grade)
        self._totals[index] += 1
        weight = 1.0 / len(group)
        for a in group:
            for table, key in zip(self._counts, a.keys(), strict=True):
                if key is not None:
                    table.setdefault(key, [0.0, 0.0, 0.0])[index] += weight

    def freeze(self):
        n = sum(self._totals)
        if not n:
            raise ValueError("no labeled cases")
        prior = tuple((v + 1) / (n + 3) for v in self._totals)
        category, detector, pair, full, profile, types = self._counts

        def layer(table, parent, index):
            out = {}
            for k, counts in table.items():
                p = parent.get(index(k), prior) if parent else prior
                total = fsum(counts) + MASS
                out[k] = tuple((v + MASS * b) / total for v, b in zip(counts, p, strict=True))
            return out

        cs = layer(category, None, None)
        ds = layer(detector, None, None)
        pairs = layer(pair, cs, lambda k: k[0])
        return Triage(prior, cs, ds, pairs, layer(full, pairs, lambda k: k[:2]),
                      layer(profile, cs, lambda k: k[0]), layer(types, pairs, lambda k: k[:2]))


class Triage:
    def __init__(self, prior, categories, detectors, pairs, profiles, without_detector, types):
        self.prior = prior
        self._tables = categories, detectors, pairs, profiles, without_detector, types

    def predict_alert(self, a):
        if not isinstance(a, Alert):
            raise ValueError("one alert required")
        c, d, pair, full, profile, kinds = a.keys()
        cs, ds, pairs, profiles, without_detector, types = self._tables
        category = cs.get(c, self.prior)
        single = ds.get(d, self.prior)
        base = pairs.get(pair, category)
        partial = (c, d, a.profile[1:]) if pair and len(a.profile) > 1 else None
        return (self.prior, category, single, base, profiles.get(full, base),
                without_detector.get(profile, category), types.get(kinds, base),
                profiles.get(partial, base), base)

    def predict(self, alerts):
        """Every distinct alert has weight one, irrespective of how many rows it spans."""
        rows = [self.predict_alert(a) for a in alerts]
        if not rows:
            raise ValueError("missing observations")
        if len(rows) == 1:
            return rows[0]
        return tuple(tuple(fsum(x) / len(rows) for x in zip(*layer, strict=True))
                     for layer in zip(*rows, strict=True))
