"""Experimental combined passive estimator. Same readout for both workloads."""
from phase_request_repeated_operation import RepeatedOperation
from phase_request_service_exchange import ServiceExchange


class ScopedExchange(RepeatedOperation, ServiceExchange):
    """Call chain(...).grouped before close(), never register a current outcome.

    RepeatedOperation calls continuation(). The temporary exchange view is
    removed before routine grouping so it cannot impersonate an opening receipt.
    """

    def _commit(self):
        super()._commit()
        for lane, link in tuple(self._link.items()):
            if not link.first:
                continue
            record = self._registrations[lane]
            if (record is None or not record.first or not record.scoped
                    or record.service != link.service or record.key != link.name
                    or record.at != link.at):
                del self._link[lane]
