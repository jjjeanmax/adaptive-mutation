"""Check agreement of two channels from a common order, never count them as votes."""
from typing import NamedTuple
from phase_handoff import Insert, Ticket, Invocation, ALL, infer, time_ok, _key, _recipient


class Booking(NamedTuple):
    key: Invocation
    recipient: int
    committed: int
    arrived: int


def corroborate(ticket, event, received, booking, *, exercise=False,
                changed=None, complete_values=False):
    """Use a change only in the registered, fully populated exercise table.

    The caller must attest the constraint independently of the two values.
    Agreement provides no protection against corruption of the original order.
    """
    base = infer(ticket,event,received,exercise=exercise).full
    if base==ALL:
        return ALL
    if not (type(booking) is Booking and _key(booking.key)
            and booking.key == event.key and _recipient(booking.recipient)
            and time_ok(booking.committed) and time_ok(booking.arrived)
            and booking.committed <= booking.arrived < event.start
            and set(ticket.sets[0]).intersection(ticket.sets[1]) == {booking.recipient}):
        return ALL
    if changed is None:
        return base
    if type(changed) is not bool or event.kind!='bit':
        return ALL
    if changed and complete_values is True:
        # A non-null test cannot vary in this table. It says nothing about
        # the caller's authority or the identity of an actual incident.
        return tuple(v for v in base if v!=2) or ALL
    return base
