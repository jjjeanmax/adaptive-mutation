"""Passive per-order matching before a read. No automated protective action.

Task identity and the epoch of an immutable owner snapshot must be supplied
independently. Phase masks are conditional on the restricted teaching model.
"""
from dataclasses import dataclass

SAME = 1
FOREIGN = 2
UNKNOWN = 3
NORMAL = 1 << 0
MAP = 1 << 3
OBJECT = 1 << 5
NAMES = ("triples", "issuer", "owner", "current", "conservative")


def _number(v):
    if type(v) is not int or v < 1:
        raise ValueError("invalid binding")


def _key(key):
    if type(key) is not tuple or len(key) != 4:
        raise ValueError("need worker, receiver, generation and field")
    for x in key:
        _number(x)


@dataclass(frozen=True)
class Snapshot:
    task: int
    epoch: int
    allowed: frozenset
    complete: bool

    def __post_init__(self):
        _number(self.task)
        _number(self.epoch)
        if type(self.allowed) is not frozenset or type(self.complete) is not bool:
            raise ValueError("a snapshot is immutable")
        for key in self.allowed:
            _key(key)


@dataclass(frozen=True)
class Decision:
    task: int
    epoch: int
    key: tuple
    scope: int
    phases: int


def match(task, key, epoch, view, triples=False):
    """Test a closed set of assignments. Missing events mean indeterminate."""
    _number(task)
    _key(key)
    _number(epoch)
    if view is None:
        return UNKNOWN
    if type(view) is not Snapshot or type(triples) is not bool:
        raise ValueError("invalid view or method")
    if task != view.task or epoch != view.epoch or not view.complete:
        return UNKNOWN
    if not triples:
        return SAME if key in view.allowed else FOREIGN
    for i in range(4):
        if not any((x[:i]+x[i+1:]) == (key[:i]+key[i+1:]) for x in view.allowed):
            return FOREIGN
    return SAME


class Reader:
    """A two-column input model. Each column has a type, not an incident role."""
    def __init__(self, link_field, value_field):
        _number(link_field)
        _number(value_field)
        if link_field == value_field:
            raise ValueError("distinct column identifiers required")
        self.effect = {link_field: MAP, value_field: OBJECT}

    def issue(self, task, key, epoch, snapshot, *, triples=False, conservative=False):
        status = match(task, key, epoch, snapshot, triples)
        if type(conservative) is not bool or key[3] not in self.effect:
            raise ValueError("unknown field or policy")
        other = self.effect[key[3]]
        if conservative or status == UNKNOWN:
            mask = NORMAL | other
        else:
            mask = NORMAL if status == SAME else other
        return Decision(task, epoch, key, status, mask)

    def use(self, prior, task, key, epoch, snapshot):
        """Re-evaluate against a fresh view at use. An epoch alone is insufficient."""
        if type(prior) is not Decision or prior.task != task or prior.key != key:
            return self.issue(task, key, epoch, None)
        return self.issue(task, key, epoch, snapshot)
