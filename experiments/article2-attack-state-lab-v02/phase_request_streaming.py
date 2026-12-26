"""One-pass passive observer with delayed, per-line completion evidence.

One instance per authenticated task revision. Only the caller assigns
task scope, clock units and provenance. tick is a monotonic ns timestamp
for the model. observed and Completed.arrived share the evidence clock.
Submit receipts as they arrive, never in advance. begin seals the evidence
for that group. issue returns immutable hypotheses before close. No action.
"""
from collections import Counter, defaultdict
from typing import NamedTuple

from phase_request_history import ALL, LIMIT, key
from phase_request_series import Intake, Link
from phase_request_idle_history import IdleHistory
from phase_request_isolated import Isolated
from phase_request_object_choice import Choice
from phase_request_prefix import Prefix
from phase_request_prior_prefix import Evidence as Brief, combine, votes
from phase_request_read_start import Evidence, agreement, view
from phase_request_restored import Hint, identity
from phase_request_service_agreement import robust
from phase_request_service_history import Context, Track
from phase_request_status_pair import _valid, status, Completed


class Estimate(NamedTuple):
    phases: int = ALL
    original: int = ALL
    support: Evidence = Evidence()


class _Past:
    """One branch after collapsing simultaneous links. Never order tied calls."""
    def __init__(self):
        self.track = Track()
        self.start = ()
        self.prefix = ()
        self.groups = 0

    def append(self, rows):
        extra = any(m=='POST' or (code is not None and not 200<=code<300)
                    for _,m,code in rows)
        self.groups = min(2, self.groups+extra)
        field,method,code = rows[0]
        if len(rows)!=1 or code is None:
            self.track = Track()
            self.start = self.prefix = None
            return
        self.track.observe(field,method,code)
        self.prefix = ((*self.prefix,(method,code,field.service))
                       if self.prefix is not None and len(self.prefix)<2 else None)
        self.start = ((*self.start,(field.service,code))
                      if method=='GET' and self.start is not None and len(self.start)<6 else None)

    def estimate(self, field, choice, mask, single, tables):
        joint,prefix,start = tables
        if type(field) is Hint:
            method = field.method
        else:
            method = field.query.method
        ctx = self.track.context(field,method) if single else Context(method)
        fixed = choice.question is None or choice.yes==choice.no
        if (type(field) is Hint and method=='POST' and single and not fixed
                and 16 in (choice.yes,choice.no)):
            mask = 16
        elif mask==ALL and fixed:
            mask = robust(joint,ctx).stable
        if fixed and mask==ALL and single and self.prefix:
            suffix = tuple((m,c,s==field.service) for m,c,s in self.prefix)
            brief = Prefix(method,suffix)
            n = len(suffix)
            prior = (ctx.tail[-n-2:-n] if len(ctx.tail)>=n+2 and ctx.tail[-n:]==suffix
                     else ())
            mask = combine(votes(prefix,Brief(brief,prior)),mask,fixed=True)
        sig = view(self.start,field.service) if method=='GET' and single else None
        proof = Evidence(method=='GET' and self.groups<2, agreement(start,sig),
                         sig is not None and any(not 200<=code<300 for code in sig.codes))
        return Estimate(proof.variants(mask)[2],mask,proof)


class PhaseStream:
    """Separate mutable state for each instance. Treat model tables as read-only."""
    def __init__(self, scope, joint, prefix, start, *models, uncertainty=0):
        self.scope = scope
        self._tables = joint,prefix,start
        self._order = IdleHistory(split=True)
        self._base = Isolated(scope,*models,uncertainty=uncertainty)
        self._past = {}
        self._waiting = {}
        self._inbox = {}
        self._at = -1
        self._invalid = False
        self._open = None
        self._size = 1
        self._issued = False
        self.counts = Counter()

    @property
    def valid(self):
        return not self._invalid and self._base.valid and self._order.valid

    def _stop(self):
        self._invalid = True
        self._past.clear()
        self._waiting.clear()
        self._inbox.clear()
        self._open = None
        return False

    def receipt(self, record, *, verified):
        """One trusted delivery per closed request. Quarantine duplicates."""
        if (not self.valid or verified is not True or not _valid(record)
                or record.scope!=self.scope or record.request not in self._inbox):
            return False
        rid = record.request
        if self._inbox[rid] is not None:
            self._inbox[rid] = False
            return False
        self._inbox[rid] = record
        return True

    def _advance(self, name, tick, observed):
        item = self._waiting.pop(name,None)
        if item is None:
            return
        when,entries = item
        rows = []
        for field, event in entries:
            rid,_ = identity(field)
            other = self._inbox.pop(rid)
            code = status(event,other,observed,verified=True)
            self.counts['n'] += 1
            self.counts['retained'] += int(code is not None)
            self.counts['marked'] += int(type(field) is Hint)
            self.counts['retained_hidden'] += int(type(field) is Hint and code is not None)
            method = field.method if type(field) is Hint else field.query.method
            rows.append((field,method,code))
        if tick-when>LIMIT:
            self._past.pop(name,None)
        else:
            self._past[name].append(rows)

    def begin(self, tick, observed, fields, *, complete):
        self._size = len(fields) if type(fields) is tuple and fields else 1
        if (self.valid and self._open is None and type(observed) is int
                and observed>self._at and type(fields) is tuple
                and all(type(x) in (Hint,Intake) for x in fields)):
            state = self._order.begin(tick,fields,complete=complete)
            if state is not None:
                owners = Counter(identity(f)[1] for f in fields)
                for k in owners:
                    self._advance(k,tick,observed)
                self._at = observed
                choices = self._base.begin(tick,state.fields,complete=True)
                if self.valid and len(choices)==self._size:
                    self._open = tick, fields, owners, choices
                    self._issued = False
                    return choices
        self._stop()
        return (Choice(),)*self._size

    def issue(self, cutoff, replies, *, trusted):
        if self.valid and self._open is not None and not self._issued:
            _,fields,owners,choices = self._open
            masks = self._base.issue(cutoff,replies,trusted=trusted)
            if self.valid and len(masks)==self._size:
                self._issued = True
                out = []
                for f,choice,value in zip(fields,choices,masks,strict=True):
                    name = identity(f)[1]
                    history = self._past.get(name) or _Past()
                    out.append(history.estimate(f,choice,value,owners[name]==1,self._tables))
                return tuple(out)
        self._stop()
        return (Estimate(),)*self._size

    def close(self, links, at, codes, *, verified):
        """Submit verified terminal links and available service codes only."""
        if (not self.valid or not self._issued or self._open is None
                or type(codes) is not dict or type(links) is not tuple
                or len(links)!=self._size or verified is not True):
            return self._stop()
        tick,fields,_,_ = self._open
        self._open = None
        if any(type(l) is not Link or not key(l.request) or l.request!=identity(f)[0]
               for f,l in zip(fields,links,strict=True)):
            return self._stop()
        mapped = self._order.close(links,codes,verified=True)
        if not mapped or not self._base.close(mapped,at):
            return self._stop()
        groups = defaultdict(list)
        moved = {}
        for f,link in zip(fields,links,strict=True):
            rid,k = identity(f)
            row = Completed(self.scope,rid,k,link.after,codes.get(rid),self._at)
            if rid in codes and not _valid(row):
                return self._stop()
            groups[k].append((f,row))
            self._inbox[rid] = None
            if k!=link.after:
                moved[k] = link.after
        # The global validator has rejected missing links, joins and cycles.
        for root in groups.keys()-set(moved.values()):
            node = root
            chain = []
            history = self._past.pop(root,None) or _Past()
            while node in groups:
                chain.extend(groups[node])
                if node not in moved:
                    break
                node = moved[node]
            if node in self._waiting or node in self._past:
                return self._stop()
            self._past[node] = history
            self._waiting[node] = tick,tuple(chain)
        return True
