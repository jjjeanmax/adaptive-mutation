"""Version-scoped passive mailbox for a single registered request.

Caller supplies a trusted, current revision and ordered receipt clock.
A new consumer snapshot is required when the revision changes. Once a
contradiction arrives it invalidates further reads of that revision.
"""
from phase_request_owner_relation import (OwnerVersion, Diagnostic, PRESENT, ABSENT,
                                           UNKNOWN, _time)
from phase_request_demand_assignment import compare


class OwnerMailbox:
    def __init__(self, book, scope, revision, request, prior, at, mask):
        self.scope = scope
        self.revision = revision
        self.request = request
        self.prior_mask = mask if _time(mask) and 1<=mask<=63 else 63
        self.ready = compare(book,scope,revision,prior,request,at,mask)
        self.at = at
        self.issue = None
        self.latest = None
        self.failed = self.ready.status==UNKNOWN
        self.stop = min([book.expires]+[x.expires for x in book.demands]) if not self.failed else 0

    def observe(self, record, received):
        """Ignore other identities. No new record grants a different revision."""
        if self.failed or record is None:
            return False
        if type(record) is not OwnerVersion:
            self.failed = True
            return False
        if ((record.scope,record.revision,record.operation) !=
                (self.scope,self.revision,self.request.token)):
            return False
        if not (record.complete is True and _time(record.revision)
                and record.status in (PRESENT,ABSENT)
                and all(_time(x) for x in (received,record.received,record.valid_from,record.until))
                and record.received==received and record.valid_from<=received<record.until
                and record.valid_from<=self.request.at and received>=self.at
                and (self.latest is None or received>=self.latest)):
            self.failed = True
            return False
        stamp = (record.valid_from,record.until,record.status)
        if self.issue is not None and self.issue!=stamp:
            self.failed = True
            return False
        self.latest = received
        self.issue = stamp
        return True

    def diagnostic(self, scope, revision, token, at):
        """Read at a consumer boundary. A result is never cached as a permission."""
        if (self.failed or not _time(at) or not _time(revision)
                or (scope,revision,token)!=(self.scope,self.revision,self.request.token)
                or not self.at<=at<self.stop):
            return Diagnostic(UNKNOWN,UNKNOWN,self.prior_mask)
        if self.issue is None or not self.latest<=at<self.issue[1]:
            return Diagnostic(UNKNOWN,self.ready.status,self.prior_mask)
        status = self.issue[2]
        return Diagnostic(status,self.ready.status,
                          self.ready.mask if status==PRESENT else self.prior_mask)
