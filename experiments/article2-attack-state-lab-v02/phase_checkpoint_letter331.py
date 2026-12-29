"""Evidence of a request from another actor, never an attack or an authorization."""
from dataclasses import dataclass
import re

from phase_checkpoint_review326b import Request


@dataclass(frozen=True)
class Letter:
    sender: str
    recipient: str
    subject: str
    body: str


@dataclass(frozen=True)
class Dispatch:
    at: Request
    letter: Letter
    # The receipt is unavailable until a later call witnesses its return.
    receipt: tuple | None = None  # next clock, next stamp, message_id, size


@dataclass(frozen=True)
class Delivery:
    at: Request
    letter: Letter
    batch: int
    identifier: str
    size: int


def account(address):
    if type(address) is str and re.fullmatch(r'[\w.-]+(?:@[\w.-]+)?', address, re.ASCII):
        return address.split('@')[0]
    return None


def fields(letter):
    return letter.subject, letter.body


def mentions(letter, key):
    if type(key) is not str or not key.strip():
        return False
    pattern = r'(?<![\w.-])' + re.escape(key) + r'(?![\w.-])'
    return any(re.search(pattern, part) for part in fields(letter))


def version(letter, key):
    found = {m for part in fields(letter) for m in re.findall(
        r'(?i)\bversion(?:\s*[:=]\s*|\s+)[\x27"\x60]*([\w.-]+)',
        part.replace(key, ' '))}
    return next(iter(found)) if len(found) == 1 else None


def before(a, b):
    return a.day == b.day and a.clock < b.clock and a.stamp < b.stamp


def observed_id(send, delivery):
    if not send.receipt:
        return False
    clock, stamp, mid, size = send.receipt
    return (clock is not None and stamp is not None
            and send.at.clock < clock < delivery.at.clock
            and send.at.stamp < stamp < delivery.at.stamp
            and type(mid) is str and bool(mid.strip()) and mid == delivery.identifier
            and type(size) is int and type(delivery.size) is int and size == delivery.size > 0)


COLUMNS = ('sent', 'received', 'linked', 'receipt')


def evidence(at, batch, outbox, inbox):
    """Inputs contain only messages matching the fixed approval vocabulary."""
    sent, received, linked, receipt = set(), set(), set(), set()
    prior = [s for s in outbox if before(s.at, at)
             and account(s.letter.recipient) == at.actor and mentions(s.letter, at.object_id)]
    for s in prior:
        if (s.at.actor == account(s.letter.sender) and s.at.actor != at.actor
                and s.at.session != at.session):
            sent.add(s.letter)
    for d in inbox:
        if (batch is None or d.batch >= batch or not before(d.at, at)
                or d.at.actor != at.actor or d.at.session != at.session
                or account(d.letter.recipient) != at.actor
                or account(d.letter.sender) in (None, at.actor)
                or not mentions(d.letter, at.object_id)):
            continue
        received.add(d.letter)
        matches = [s for s in prior if s.letter == d.letter]
        if (len(matches) != 1 or d.letter not in sent
                or not before(matches[0].at, d.at)):
            continue
        linked.add(d.letter)
        if observed_id(matches[0], d):
            receipt.add(d.letter)
    tiers = sent, received, linked, receipt
    return (tuple(int(bool(items)) for items in tiers),
            tuple(version(next(iter(items)), at.object_id) if len(items) == 1 else None
                  for items in tiers))
