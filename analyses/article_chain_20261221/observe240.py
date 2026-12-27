"""Two observations of a request, a separately closed ledger, no reference input."""
from collections import Counter, defaultdict
from observe239 import (Session as Control, ident, num, require, fields,
                        job, GAP, UNKNOWN, Call, Result)
from phase_request_attempt_history import AttemptHistory


class Session(Control):
    """Retain the 239 marker-free arm only as an unbound comparison."""
    def __init__(self, session, u, model, *, original=False):
        super().__init__(session, u, model, original=original)
        self.model = model
        self.histories = {}
        self.assigned = {}
        self.received = {}
        self.expected = {}
        self.diagnostics = Counter()
        self.single = set()

    def feed(self, row):
        require(type(row) is dict)
        op = row.get('op')
        if op in ('bind','accept'):
            # Reuse schema, range, uniqueness-at-issue and per-session clock checks.
            # Keep two streams separate, including duplicates within either stream.
            self.origins = self.assigned if op=='bind' else self.received
            try:
                return super().feed(dict(row, op='bind'))
            finally:
                self.origins = {}
        if op=='end':
            owner = job(row)
            active = owner in self.current
            known = owner in self.histories or owner in self.expected.values()
            out = super().feed(row)
            self.histories.pop(owner, None)
            self.diagnostics['matched_end' if known else 'unmatched_end'] += 1
            if active:
                self.diagnostics['end_during_group'] += 1
            return out
        return super().feed(row)

    def _resolve(self, call, at):
        token = call['token']
        signature = call['method'],call['service']
        sent = self.assigned.pop(token, ())
        seen = self.received.pop(token, ())
        entries = [*sent, *seen]
        if len(sent)>1 or len(seen)>1 or any(e[4]!=signature for e in entries):
            return 'conflict', None, 0
        if not entries:
            return 'absent', None, 0
        owner = entries[0][0]
        if any(e[0]!=owner for e in entries):
            return 'conflict', None, 0
        # The close must check even an unpaired or late source, on the very
        # first request as well. This record never supplies a phase label.
        self.expected[token] = owner
        if owner in self.ended:
            return 'ended', None, 0
        if not sent or not seen:
            return 'absent', None, 0
        issue, intake = sent[0], seen[0]
        start = call['available']
        until = min(issue[3], intake[3], min(start, intake[1])+GAP)
        if (issue[1]+self.margin >= intake[1] or
            max(issue[2],intake[2])+self.margin >= at or at+self.margin >= until):
            return 'late', None, 0
        if issue[2]+self.margin < start:
            self.diagnostics['assigned_before_fields'] += 1
        self.diagnostics['two_records'] += 1
        return 'source', owner, until

    def _issue(self, row, at):
        replies = super()._issue(row, at)
        self.single.clear()
        if row['change'] is not None:
            for h in self.histories.values():
                h.interrupt()
        streams = defaultdict(list)
        self.expected.clear()
        for call, answer in zip(row['calls'], replies, strict=True):
            state, owner, limit = self._resolve(call, at)
            if self.gap:
                state, owner = 'absent', None
            answer['binding'] = state
            if state=='conflict':
                self.diagnostics['disagreement'] += 1
            if state in ('ended','conflict','late'):
                answer.update(main=63, fixed=63)
            if owner is None:
                continue
            key = self.session,call['token']
            self.valid_until[key] = limit
            self.by_owner.setdefault(owner, []).append(key)
            self.claimed[call['token']] = owner
            self.current[owner] = (call['token'], limit)
            answer.update(task=owner[0],version=owner[1],attempt=owner[2])
            streams[owner].append((Call(*(call[k] for k in
                ('token','before','method','service','kind'))), answer))
        for owner, group in streams.items():
            hist = self.histories.get(owner)
            if hist is None or at-hist.last>GAP:
                self.diagnostics['cold'] += len(group)
                masks = (UNKNOWN,)*len(group)
            else:
                masks = hist.estimate(at, [q for q,_ in group], self.change)
            for (q,ans), (main,fixed) in zip(group,masks,strict=True):
                ans.update(main=main,fixed=fixed)
                if main.bit_count()==1:
                    self.single.add(q.token)
        return replies

    def active(self, owner, token, at):
        """For parallel calls, check this token, not just the most recent one."""
        if (self.failed or self.gap or num(at)<self.last or type(owner) is not tuple
                or len(owner)!=3 or type(owner[1]) is not int
                or not all(type(x) is str for x in owner[::2]) or type(token) is not str):
            return False
        self.last = at
        return bool(self.pending and token in self.single and self.claimed.get(token)==owner
                    and owner not in self.ended and self.tracker.tick+self.margin<at
                    and at+self.margin < self.valid_until.get((self.session, token), 0))

    def _close(self, row, at):
        fields(row, 'op session at results')
        require(self.pending is not None and type(row['results']) is list)
        tick, shown = self.pending
        # The frozen observer validates service aliases, timing and outcome types.
        # It never infers an attempt from the lane of a service alias.
        records, matched = [], defaultdict(list)
        conflict = False
        for q,x in zip(shown,row['results'],strict=True):
            fields(x, 'token before after status joined witness task version attempt')
            owner = None if x['task'] is x['version'] is x['attempt'] is None else job(x)
            if q.token in self.expected and self.expected[q.token]!=owner:
                conflict = True
                self.diagnostics['ledger_mismatch'] += 1
            records.append(dict(x,task=None,version=None,attempt=None))
            result = Result(q.token,x['after'],x['status'],x['joined'])
            matched[owner].append((q._replace(before=x['before']),result,x['witness']))
        claims = tuple(self.claimed)
        for token in claims:
            key = self.session,token
            self.valid_until[key] = min(self.valid_until[key], at)
        self.claimed.clear()
        super()._close(dict(row,results=records), at)
        self.expected.clear()
        if conflict:
            self.conflicts += 1
            self.gap = True
            for token in claims:
                self.valid_until.pop((self.session,token),None)
        if self.gap or None in matched:
            self.histories.clear()
            self.diagnostics['unidentified_close'] += len(matched.get(None,()))
            return
        for owner, rows in matched.items():
            if owner not in self.ended:
                if owner not in self.histories:
                    self.histories[owner] = AttemptHistory(self.model)
                self.histories[owner].close(tick,rows)
