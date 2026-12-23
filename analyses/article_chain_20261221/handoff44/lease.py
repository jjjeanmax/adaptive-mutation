"""Passive diagnostic for a local process dedicated to one enrolled invocation."""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class SingleUse:
    binding: tuple
    task: str
    command: tuple
    _owned: object = field(repr=False)

    def verify(self, receipt, issued_digest, witness, candidate, now_ns):
        # The launcher keeps the original process object. A PID, alias,
        # expression of intent or adjacent task cannot stand in for it.
        valid = (candidate is not None and candidate is self._owned
                 and receipt['decision_sha256'] == issued_digest
                 and tuple(receipt['binding']) == self.binding
                 and receipt['task_id'] == self.task and self.command == witness
                 and receipt['reason'] == 'retained' and len(receipt['phases']) == 1
                 and receipt['automatic_defender_action_authorized'] is False
                 and candidate.poll() is None)
        checked = now_ns()
        valid = (valid and receipt['checked_ns'] <= checked < receipt['valid_until_ns']
                 and checked - receipt['tick_ns'] <= receipt['deadline_ns'])
        return bool(valid), checked
