"""Bound repeated evidence from a common training group at each prefix.

All inputs must have been observed before the decision. A group is a
training-only source of dependence. Never feed an organization, a label,
or a session identifier into a feature key. No action is authorized here.
"""
from math import fsum, isfinite, inf


def positive(x):
    return type(x) in (int, float) and isfinite(x) and x > 0


def chain(keys):
    if type(keys) is not tuple:
        raise ValueError('a tuple of nested observation keys is required')
    prefix = []
    for depth,key in enumerate(keys, 1):
        if key is None:
            if any(k is not None for k in keys[depth:]):
                raise ValueError('incomplete ancestor')
            break
        prefix.append(key)
        yield tuple(prefix)


class Groups:
    def __init__(self, classes):
        if type(classes) is not int or classes < 2:
            raise ValueError('at least two classes required')
        self.classes = classes
        self.rows = {}

    def add(self, group, keys, label, weight=1.0):
        if (group is None or type(label) is not int or not 0 <= label < self.classes
                or not positive(weight)):
            raise ValueError('missing group, invalid label or weight')
        path = ((), *chain(keys))
        # Validate all dictionary keys before adding to any level.
        hash((group, path))
        for key in path:
            groups = self.rows.setdefault(key, {})
            if group not in groups:
                groups[group] = [0.0]*self.classes
            groups[group][label] += weight

    def freeze(self, k, mass):
        if (type(k) not in (int, float) or not (0 <= k <= inf)
                or not positive(mass) or not self.rows):
            raise ValueError('invalid scale or missing training examples')
        table = {}
        for path, groups in self.rows.items():
            # Insertion order puts each parent before all its descendants.
            prior = table[path[:-1]] if path else (1.0,)*self.classes
            counts = [v*mass if path else v for v in prior]
            for row in groups.values():
                n = fsum(row)
                scale = 1.0 if k == inf else (1.0+k)/(n+k)
                for i,x in enumerate(row):
                    counts[i] += x*scale
            total = fsum(counts)
            if not positive(total):
                raise ValueError('invalid total')
            table[path] = tuple(x/total for x in counts)
        return Model(table)


class Model:
    def __init__(self, table):
        self._table = table

    def predict(self, keys):
        result = self._table[()]
        for path in chain(keys):
            result = self._table.get(path,result)
        return result
