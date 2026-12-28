"""Check assumptions of a common service recovery on an already linked pair.

No negative observation in this layer can remove q0 from the input.
"""
from phase_request_common_window import CommonWindow, CATALOG, OPEN
from phase_request_arrival import ALL

MODES = ('base','common','order','catalog','both','strict')


class ConsistentWindow(CommonWindow):
    def __init__(self):
        super().__init__()
        self.sequence = {}
        self.access = {}
        self.at_open = {}
        self.incomplete = set()

    def _commit(self):
        active = set()
        events = {}
        for call,result,bit,_ in self.pending:
            service = call.service
            touched = {call.before,result.after}
            if active & touched:
                self.incomplete.add(service)
            active.update(touched)
            # Migrate accumulated evidence only along already validated links.
            prev = self.access.pop(call.before,{})
            saved = self.at_open.pop(call.before,None)
            if call.kind==CATALOG and call.method=='GET':
                prev[service] = None if result.status is None else result.status
            elif not call.kind and call.method=='GET':
                prev[service] = None
            if call.kind==OPEN and call.method=='POST':
                saved = prev.get(service,0)
                outcomes = events.setdefault(service,set())
                if bit is False and result.status==401 and result.after==call.before:
                    outcomes.add(False)
                if bit is True and result.status==200 and result.after!=call.before:
                    outcomes.add(True)
            self.access[result.after] = prev
            self.at_open[result.after] = saved
        for service,outcomes in events.items():
            state = self.sequence.get(service,0)
            if len(outcomes)>1:
                self.incomplete.add(service)
            # Count only strictly ordered denial, success, denial.
            if state<3 and bool(state==1) in outcomes:
                self.sequence[service] = state+1
        super()._commit()
        if len(self.access)>2:
            self.disabled = True
            self.access.clear()
            self.at_open.clear()

    def issue(self,base,at,call,receipts=(),*,changed=False):
        common = super().issue(base,at,call,receipts,changed=changed)[2]
        if changed:
            self.access.clear()
            self.at_open.clear()
            self.sequence.clear()
            self.incomplete.clear()
        if base==common:
            return (base,)*len(MODES)
        service = call.service
        consistent = self.sequence.get(service,0)<3
        status = self.at_open.get(call.before)
        catalog = status is None or status==0 or 200<=status<300
        known = status is not None and service not in self.incomplete
        return (base,common,common if consistent else base,common if catalog else base,
                common if consistent and catalog else base,
                common if consistent and catalog and known else base)
