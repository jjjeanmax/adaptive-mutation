"""Passive two-service readout. No opening acknowledgement is reconstructed.

The source is an ordered, complete service log for two fixed serial tasks,
with non-reused binding keys. The client projection may be missing. Neither
this linkage nor a singleton label may be used as permission to act.
"""
from typing import NamedTuple

from phase_request_arrival import adjusted
from phase_request_handler_history import CATALOG, DESCRIBE, OPEN, UNMAPPED
from phase_request_outcome_history import Note
from phase_request_relative_span import extend
from phase_request_scoped_exchange import ScopedExchange
from phase_request_two_lines import ALL, DEPTH, GAP
from phase_request_worker_history import Seen, key


class Comparison(NamedTuple):
    original: int
    pair: int
    continued: int
    support: int  # 0 absent, 1 two reads, 2 two reads followed by verified retries


class _Exchange(NamedTuple):
    token: str
    binding: str
    service: int
    issued: int
    ok: bool
    read: bool
    received: int = -1


def _receipt(row, marks, reports, at):
    if row.received >= 0 or len(marks) != 1 or len(reports) != 1:
        return None
    mark, report = marks[0], reports[0]
    if (type(mark) is not Seen or type(report) is not Note
            or not all(key(v) for v in (mark.token, report.token, mark.after,
                                        report.before, report.after))
            or not row.token == mark.token == report.token
            or not row.binding == mark.after == report.before == report.after
            or report.ok is not row.ok
            or any(type(t) is not int for t in (mark.stamp, report.returned, report.received))
            or not row.issued <= mark.stamp == report.returned <= report.received < at):
        return None
    return row._replace(received=report.received)


class ServicePair(ScopedExchange):
    """Call compare_pair once per arrival, then close after recording the output."""

    def __init__(self, model, rules):
        super().__init__(model, rules)
        self._trail = [[], []]

    def _commit(self):
        # Preserve raw provenance: the parent can reconstruct some missing fields.
        by_lane = {}
        for (_, _, row), raw in zip(self._closed, self._raw, strict=True):
            by_lane.setdefault(row[0], []).append(raw)
        tick = self.tracker.tick
        super()._commit()
        for lane, items in by_lane.items():
            track = self._trail[lane]
            if len(items) != 1:
                track.clear()
                continue
            q, r, witness, checked = items[0]
            is_read = (q.method == 'GET' and q.kind in (DESCRIBE, CATALOG, UNMAPPED)
                       and r.status in (200, 401, 404) and witness is None)
            retry = (q.method == 'POST' and q.kind == OPEN and r.status == 401
                     and witness is False and checked)
            if q.before != r.after or r.joined or not (is_read or retry):
                track.clear()
                continue
            if (track and (not 0 < tick - track[-1].issued <= GAP
                           or track[-1].binding != q.before
                           or not 0 <= track[-1].received < tick)):
                track.clear()
            if is_read:
                if track and (not track[-1].read or track[-1].service == q.service):
                    track.clear()
                del track[:-1]
            elif (len(track) < 2 or (len(track) > 2 and track[-1].service != q.service)
                  or q.service not in (track[0].service, track[1].service)
                  or (len(track) == 2 and tick - track[0].issued > GAP)
                  or len(track) >= DEPTH):
                track.clear()
                continue
            track.append(_Exchange(q.token, q.before, q.service, tick, r.status == 200,
                                   is_read))

    def _open(self, at, q, receipts, notice):
        super()._open(at, q, receipts, notice)
        for track in self._trail:
            if not track:
                continue
            if notice is not None or at - track[-1].issued > GAP:
                track.clear()
                continue
            for i, row in enumerate(track):
                marks = [r for r in receipts if r.token == row.token]
                reports = [r for r in self._batch if type(r) is Note and r.token == row.token]
                if not marks and not reports:
                    continue
                replacement = _receipt(row, marks, reports, at)
                if replacement is None:
                    track.clear()
                    break
                track[i] = replacement

    def _support(self, at, q, change):
        t = self.tracker
        entry = t.live.get(q.before)
        if entry is None or entry[3] or not self._complete:
            return 0
        lane = entry[0]
        track = self._trail[lane]
        if (len(track) < 2 or not track[0].read or not track[1].read
                or track[0].service == track[1].service
                or q.service not in (track[0].service, track[1].service)
                or not entry[2] < track[0].issued
                or not 0 < at - track[-1].issued <= GAP
                or any(row[0] == lane for _, _, row in self._closed)
                or any(r.binding != q.before or not 0 <= r.received < at for r in track)
                or change is not None and change.service in (track[0].service, track[1].service)
                and change.ended >= track[0].issued):
            return 0
        opening = q.method == 'POST' and q.kind == OPEN
        if len(track) > 2:
            return 2 if opening and track[-1].service == q.service else 0
        reading = q.method == 'GET' and q.kind in (DESCRIBE, CATALOG, UNMAPPED)
        return int((reading or opening) and at - track[0].issued <= GAP)

    def compare_pair(self, at, q, receipts=(), *, notes=(), notice=None, change=None,
                     proof=None):
        answer = self.chain(at, q, receipts, notes=notes, notice=notice,
                            change=change, proof=proof).grouped
        unchanged = Comparison(answer, answer, answer, 0)
        if self.broken or answer != ALL:
            return unchanged
        support = self._support(at, q, change)
        if not support:
            return unchanged
        # A read-only second evaluation. No synthetic acknowledgement or correction
        # to any previous emission. Union across possible missing handler fields.
        t = self.tracker
        lane = t.live[q.before][0]
        history, span, _ = t._view(q, lane, at)
        mask = adjusted(t._infer(q, history, span, False), q, at, lane, self.kept, change)[0]
        for kind, pair in t.model.resolve(history, q.method, q.service, q.kind):
            mask |= adjusted(extend(pair, span), q._replace(kind=kind), at,
                             lane, self.kept, change)[0]
        return Comparison(answer, mask if support == 1 else answer, mask, support)
