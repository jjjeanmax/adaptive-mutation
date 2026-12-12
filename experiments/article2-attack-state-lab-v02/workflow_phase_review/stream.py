"""Causal work and phase diagnostics from the sealed learner and a trusted local evidence feed."""
import argparse
from pathlib import Path
import time

from workflow_queue_admission_fit.model import Session
from workflow_queue_admission_fit.stream import HERE, load_model
from workflow_queue_lineage.stream import DecisionStream, PERIOD_NS, publish
from workflow_queue_v2.stream import read_lines, MAX_INPUT_MESSAGES
from .relation import UNKNOWN, Observation, Witness, binding_key, interpret, natural


class PhaseStream(DecisionStream):
    version = 'lab02.scoped-queue-phase/1'
    observer = Observation

    def __init__(self, entity, sid, epoch, scope, boot, origin_ns, emit):
        self.key = binding_key([entity, sid, epoch, scope, 'CLOCK_MONOTONIC/' + boot])
        super().__init__(sid, epoch, boot, origin_ns, emit)
        self.model = Session(sid, epoch, load_model(HERE))
        self.witnesses = {}

    def advance(self, now):
        while not self.stopped and self.next_tick <= now:
            t = self.next_tick
            model_row = self.model.decide(t)
            work = self.session.snapshot_status(t)
            self.witnesses = {k:w for k,w in self.witnesses.items() if w.end_ns > t}
            result = interpret(self.key, t, model_row['point'], work, self.witnesses.values(),
                               snapshot_ns=self.session.last_source, work_tokens=self.session.active_tokens)
            # Same scoped context at the same cutoff, with both work observations masked.
            context = interpret(self.key, t, model_row['point'], dict.fromkeys(work, UNKNOWN),
                                self.witnesses.values())
            self.emit({**result, 'type':'decision', 'issued_for_binding':self.binding,
                       'context_only_phases':context['phases'],
                       'work_probability':model_row['probability'], 'work_basis':model_row['basis'],
                       'admission_integrity':self.session.receipt_diagnostics(),
                       'snapshot_ns':self.session.last_source})
            self.next_tick += PERIOD_NS

    def ingest(self, event, now):
        self.advance(now)
        if self.stopped:
            return 'closed'
        if type(event) is dict and event.get('type') == 'witness':
            required = {'type','binding','task_binding','kind','start_ns','end_ns','evidence_id'}
            if not required <= event.keys() or event.keys() - required - {'work_token'}:
                return 'invalid_witness'
            try:
                key = binding_key(event['task_binding'])
                if key != self.key or type(event['binding']) not in (list, tuple) or any(
                        type(a) is not type(b) or a != b for a,b in
                        zip(event['binding'], self.binding, strict=True)):
                    return 'foreign_binding'
                if not natural(now) or event['end_ns'] <= now:
                    return 'expired_or_invalid_witness'
                witness = Witness(key, event['kind'], event['start_ns'], event['end_ns'], now,
                                  event['evidence_id'], event.get('work_token'))
            except (TypeError, ValueError):
                return 'invalid_witness'
            if witness.evidence_id in self.witnesses:
                return 'duplicate_witness'
            self.witnesses[witness.evidence_id] = witness
            return 'queued'
        # The parent validates the outer binding and rejects pre-enrollment source times.
        status = super().ingest(event, now)
        if type(event) is dict and event.get('type') == 'snapshot' and status in (
                'queued','malformed_snapshot','incomplete_snapshot','late_or_invalid_ingress'):
            args = (self.binding[0], self.binding[1], event.get('revision'), event.get('source_ns'), now,
                    event.get('items'))
            self.model.receive(*args, complete=event.get('complete'))
        return status

def main():
    import os
    import queue
    import sys
    import threading

    parser = argparse.ArgumentParser(description=__doc__)
    for field in ('entity','sid','epoch','scope'):
        parser.add_argument('--' + field, required=True)
    parser.add_argument('--boot', help='local monotonic clock boot identifier')
    args = parser.parse_args()
    boot = args.boot
    if boot is None:
        path = Path('/proc/sys/kernel/random/boot_id')
        if not path.is_file():
            parser.error('specify --boot for this local clock')
        boot = path.read_text().strip()
    stream = PhaseStream(args.entity, args.sid, args.epoch, args.scope, boot, time.monotonic_ns(), publish)
    pipe = os.fdopen(os.dup(sys.stdin.fileno()), 'rb', buffering=0)
    events = queue.Queue(maxsize=MAX_INPUT_MESSAGES)
    threading.Thread(target=read_lines, args=(pipe,events),daemon=True).start()
    publish({'type':'ready','version':stream.version,'binding':stream.binding,
             'task_binding':stream.key,'period_ns':PERIOD_NS})
    while not stream.stopped:
        stream.advance(time.monotonic_ns())
        try:
            event = events.get(timeout=max(0,(stream.next_tick-time.monotonic_ns())/1e9))
        except queue.Empty:
            continue
        outcome = stream.ingest(event, time.monotonic_ns())
        if outcome != 'queued':
            publish({'type':'receipt_status','binding':stream.binding,'status':outcome})


if __name__ == '__main__':
    main()
