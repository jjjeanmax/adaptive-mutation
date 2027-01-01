"""Join a trusted publisher's reading to one service operation.

Identity, commit order and immutable revision stamps are supplied by the
trusted registry. No conclusion about a user's intent follows from a match.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Key:
    service: str
    generation: int
    operation: int

    def valid(self):
        return (type(self.service) is str and bool(self.service)
                and all(type(i) is int and i > 0 for i in (self.generation, self.operation)))


@dataclass(frozen=True)
class Receipt:
    key: Key
    endpoint_was_live: bool
    revision: int
    issued: int


def check(key, receipt, start, deadline, current_revision=None):
    """None means unavailable. False rules out a positive confirmation."""
    if (type(key) is not Key or not key.valid() or type(receipt) is not Receipt
            or type(receipt.key) is not Key or not receipt.key.valid() or receipt.key != key
            or type(receipt.endpoint_was_live) is not bool
            or type(receipt.revision) is not int or receipt.revision < 1
            or any(type(t) is not int or t < 0 for t in (receipt.issued, start, deadline))
            or not start <= receipt.issued <= deadline):
        return None
    if current_revision is not None:
        if type(current_revision) is not int or current_revision < 1:
            return None
        if receipt.revision != current_revision:
            return False
    return receipt.endpoint_was_live
