"""One observed type-change bit per subsequent message on a trusted line.

No message type, procedure identity, path, status, absolute length or actor
is passed to the estimator. This is passive and has no controller effects.
"""
from types import MappingProxyType

from phase_line_size import ALL, Decision, LineSupport, describe


class ChangeSupport:
    def __init__(self, schema, examples):
        basic = []
        transitions, combined = {}, {}
        for rows, cut, changes, phase in examples:
            shape = describe(rows,cut)
            if (shape is None or not self._valid(changes,len(rows))
                    or type(phase) is not int or not 0 <= phase < 6):
                raise ValueError("invalid development sample")
            basic.append((rows,cut,phase))
            for bank, key in ((transitions,changes),(combined,(shape[4],changes))):
                bank[key] = bank.get(key,0) | 1<<phase
        self.basic = LineSupport(schema,basic)
        self.transitions = MappingProxyType(transitions)
        self.combined = MappingProxyType(combined)

    @staticmethod
    def _valid(changes,n):
        return (type(changes) is tuple and len(changes)==n-1
                and all(type(bit) is bool for bit in changes))

    def predict(self, rows, cut, changes, *, schema, complete, bits_only=False):
        if (type(schema) is not str or schema!=self.basic.schema or complete is not True
                or type(bits_only) is not bool):
            return Decision(ALL,"unverified_history")
        shape = describe(rows,cut)
        if shape is None:
            return Decision(ALL,"invalid_history")
        if changes is None:
            if bits_only:
                return Decision(ALL,"missing_type")
            answer = self.basic.estimate(rows,cut,schema=schema,complete=complete)
            return Decision(answer.phases,"length_only")
        if not self._valid(changes,len(rows)):
            return Decision(ALL,"invalid_changes")
        bank,key = (self.transitions,changes) if bits_only else (self.combined,(shape[4],changes))
        return Decision(bank[key],"observed") if key in bank else Decision()
