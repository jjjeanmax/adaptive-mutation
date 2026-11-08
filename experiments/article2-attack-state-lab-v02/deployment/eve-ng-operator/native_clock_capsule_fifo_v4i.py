"""Explicit I adapter: original synchronous sample, FIFO-derived capsules only.

No transport/numerical validation is replaced. Each writer invocation calls the
original capsule method on an isolated view of already received exact samples.
Its write clock is real; a later producer sample cannot enter an earlier view.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import threading
from types import SimpleNamespace

import native_clock_channel_v4 as original

HERE = Path(__file__).resolve().parent
ORIGINAL_CLOCK_SHA = '6157fff3ea418e282fca85b1294e39c02340c5218bf4beeffe1dd925a01ecb54'
MAX_PAIR_SNAPSHOT_BYTES = 65536


def check_original():
    original.require(Path(original.__file__).resolve() == HERE / 'native_clock_channel_v4.py' and
                     original.sha(Path(original.__file__).read_bytes()) == ORIGINAL_CLOCK_SHA,
                     'I_original_synchronous_clock_module_pin_required')


class CapsuleFIFOClockV4i:
    """One producer calls sample/freeze; the single FIFO writer calls commit.

    The wrapped original keeps query/raw/first-receipt fsync and all numerical
    checks in sample(). Only capsules and their receipts move to the writer.
    """
    def __init__(self, channel):
        check_original()
        original.require(type(channel) is original.ActualClockChannel,
                         'I_genuine_original_clock_channel_required')
        self._channel = channel
        self._lock = threading.Lock()
        self._frozen = {}
        self._next_query = 0
        self._committing_query = None
        self._commit_failure = False

    def __getattr__(self, name):
        return getattr(self._channel, name)

    def sample(self):
        # Exact original method owns all 3 primary durable writes and checks.
        return self._channel.sample()

    def capsule(self):
        with self._lock:
            original.require(not self._frozen and self._next_query == 0 and
                             len(self._channel.samples) == 2 and not self._channel.capsules,
                             'I_only_initial_two_anchor_capsule_is_synchronous')
            return self._channel.capsule()

    def freeze_post_sample(self, query_index):
        c = self._channel
        with self._lock:
            original.require(type(query_index) is int and query_index == self._next_query and
                             0 <= query_index < 22 and not c._closed and
                             len(c.samples) == query_index + 3 and len(c.capsules) >= 1,
                             'I_exact_per_query_post_sample_snapshot_required')
            packet = {'kind': 'I_frozen_original_post_sample_for_FIFO_capsule',
                      'query_index': query_index, 'capsule_index': query_index + 1,
                      'asset_id': c.asset, 'boot_id': c.boot,
                      'reference_clock_id': c.reference_clock_id,
                      'original_clock_module_sha256': ORIGINAL_CLOCK_SHA,
                      'samples': copy.deepcopy(c.samples)}
            raw = original.canonical(packet)
            original.require(len(raw) <= MAX_PAIR_SNAPSHOT_BYTES // 2,
                             'I_bounded_clock_snapshot_metadata_required')
            self._frozen[query_index] = original.sha(raw)
            self._next_query += 1
            return json.loads(raw)

    def commit_frozen_capsule(self, packet):
        """Called only by the one FIFO retention writer, before series append."""
        c = self._channel
        raw = original.canonical(packet)
        with self._lock:
            query = packet.get('query_index')
            original.require(type(query) is int and query in self._frozen and
                             self._frozen[query] == original.sha(raw) and
                             packet['capsule_index'] == query + 1 == len(c.capsules) and
                             len(packet['samples']) == query + 3 and not c._closed and
                             self._committing_query is None and not self._commit_failure,
                             'I_immutable_FIFO_clock_snapshot_or_ordinal_changed')
            original.require(packet['asset_id'] == c.asset and packet['boot_id'] == c.boot and
                             packet['reference_clock_id'] == c.reference_clock_id and
                             packet['original_clock_module_sha256'] == ORIGINAL_CLOCK_SHA,
                             'I_frozen_clock_namespace_changed')
            # Crucially do not use c.samples here: the producer may already
            # have received query+1 while this earlier metadata job runs.
            view = SimpleNamespace(asset=c.asset, boot=c.boot, directory=c.directory,
                reference_clock_id=c.reference_clock_id, wall_ns=c.wall_ns, perf_ns=c.perf_ns,
                samples=copy.deepcopy(packet['samples']), capsules=c.capsules,
                _closed=c._closed, _capsule_sample_count=c._capsule_sample_count)
            self._committing_query = query
        # No shared lock across fsync: the producer is allowed to finish and
        # freeze the next already-validated sample while this writer runs.
        before = c.wall_ns()/1e9
        try:
            capsule_raw, receipt_raw = original.ActualClockChannel.capsule(view)
        except BaseException:
            with self._lock:
                self._commit_failure = True
                self._committing_query = None
            raise
        committed = c.wall_ns()/1e9
        with self._lock:
            c._capsule_sample_count = view._capsule_sample_count
            del self._frozen[query]
            self._committing_query = None
            receipt = json.loads(receipt_raw)
            original.require(packet['samples'][-1]['reference_after_epoch'] <= before <=
                             receipt['reference_before_epoch'] <= receipt['reference_received_epoch'] <= committed,
                             'I_capsule_availability_must_follow_actual_sample_and_fsync')
            return {'query_index': query, 'capsule_index': query + 1,
                    'capsule_sha256': original.sha(capsule_raw),
                    'capsule_receipt_sha256': original.sha(receipt_raw),
                    'capsule_commit_started_reference_epoch': before,
                    'capsule_received_reference_epoch': receipt['reference_received_epoch'],
                    'capsule_both_files_durable_reference_epoch': committed,
                    'original_sample_count': len(packet['samples'])}

    def pending_snapshot_count(self):
        with self._lock:
            return len(self._frozen)

    def close(self):
        # A failure may leave a received sample without a derived capsule;
        # its original raw/first receipt are already durable and are retained.
        # The collector separately proves writer quiescence before calling.
        with self._lock:
            original.require(self._committing_query is None, 'I_clock_close_requires_exited_capsule_writer')
        return self._channel.close()
