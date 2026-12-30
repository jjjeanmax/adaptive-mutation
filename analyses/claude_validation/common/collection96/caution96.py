"""Осторожный вид правила evidence: при выполненном условии ответ {q0, q2} вместо {q2}. Нужен как контроль воздержания.

Условие то же, что в Chain.revise: раньше на этой службе был ответ ровно {q1}, и два чтения на ней подряд получили 401.
Ответ меняется при самом срабатывании, даже если исходный уже {q2}: два назначения при таком входе неразличимы.
"""
from phase_request_confirmed_chain import Chain
from phase_request_handler_history import OPEN
from phase_request_ingress import ALL

BOTH = 5                                   # {q0, q2}


class Cautious(Chain):
    def __init__(self, base):
        super().__init__(base, evidence=True, continuation=False)

    def revise(self, event, raw):
        answer, q = super().revise(event, raw), event[1]
        fired = raw != ALL and q.method == "POST" and q.kind == OPEN and self.block.get(q.service) == (2, True)
        return BOTH if fired else answer
