"""Passive temporal candidates only. One scope per verified device, principal and epoch.

Neither process names nor unique interval overlap prove ownership. Never use as
an authorization, binding, or independent label. Timestamps are microseconds.
"""
from typing import NamedTuple
from phase_login_origins import ACCESS


class Notice(NamedTuple):
    scope: object
    session: object
    opened: int
    received: int
    hypothesis: int
    # Include the time of receipt of an end if available, never the end alone.
    end: int | None = None
    end_received: int | None = None


def direct(parent, leader, parent_kind):
    """Test fields inside one record, with no lookup into later parent telemetry."""
    return (parent_kind is True and type(parent) is str and parent not in ('','0')
            and parent.strip()==parent and type(leader) is str and parent==leader)


def candidate(scope, start, receipt, notices):
    """Return one prior temporal candidate or None. Absence of notices is unobservable."""
    if type(scope) is not object or type(start) is not int or type(receipt) is not int:
        return None
    if not 0<=start<=receipt:
        return None
    choice, seen = None, set()
    for note in notices:
        if note.scope is not scope:
            continue
        if type(note.received) is not int:
            return None
        if note.received>=receipt:
            continue
        if (type(note.session) is not object or type(note.opened) is not int
                or not 0<=note.opened<=note.received or note.session in seen):
            return None
        seen.add(note.session)
        if note.opened>start:
            continue
        if note.end_received is not None:
            if type(note.end_received) is not int:
                return None
            if note.end_received<receipt:
                if type(note.end) is not int or not note.opened<=note.end<=note.end_received:
                    return None
                if note.end<start:
                    continue
        if choice is not None:
            return None
        # Do not let a caller see the future end on the returned object.
        choice = Notice(scope,note.session,note.opened,note.received,note.hypothesis)
    return choice


def conditional_action(parent, leader, parent_kind, notice, mask):
    """Return a conditional description of the action, never a task phase."""
    if (not direct(parent,leader,parent_kind) or notice is None
            or type(notice.hypothesis) is not int or notice.hypothesis!=ACCESS
            or type(mask) is not int or mask not in (8,32)):
        return 40
    return mask
