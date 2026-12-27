"""Passive per-task histories across a reported configuration change.

A switch can truncate a run of operations. Its elapsed time is still observed,
but that run is not an estimate of the normal duration of a complete run.
The service-specific status 409 is optional evidence only in the study adapter.
No phase, actor, scheduled change or open request outcome is an input.
"""
from phase_request_two_lines import GAP
from phase_request_worker_history import GroupHistory


class Interrupted(GroupHistory):
    """Supply completed notices on the first *strictly later* group.

    'notice' retires the duration scale. 'clear' discards the whole feature
    history. 'response' uses only closed service conflicts. 'original' is a
    control. None of these options terminates or reassigns the caller.
    """
    def __init__(self, mode):
        if mode not in ('original','notice','response','clear'):
            raise ValueError('unknown mode')
        super().__init__()
        self.mode = mode
        self.interrupted = [False,False]
        self.last_notice = -1

    def _interrupt(self,k):
        line = self.series[k]
        if line is not None:
            self.interrupted[k] = True
            self.series[k] = (*line[:4],0)

    def issue(self,at,calls,receipts,swaps=frozenset(),*,notice=None):
        if notice is not None:
            if (self.pending or type(at) is not int or type(notice) is not tuple
                    or len(notice)!=2 or not all(type(x) is int for x in notice)
                    or not 0<=notice[0]<=notice[1]<at
                    or not self.last_notice < notice[1]):
                self._stop()
            self.last_notice = notice[1]
            if self.mode=='clear':
                self.past = [(),()]
                self.last = [-1,-1]
                self.transfer = [None,None]
                self.series = [None,None]
            if self.mode=='notice':
                for k in (0,1):
                    self._interrupt(k)
        items = super().issue(at,calls,receipts,swaps)
        if not any(self.interrupted):
            return items
        # The first operation of a new run may still refer to the old span.
        adjusted = []
        for item in items:
            k = item.claimed
            if k>=0 and self.interrupted[k] and item.context[k] is not None:
                hist,span,transfer = item.context[k]
                if span is not None and span[4]:
                    view = list(item.context)
                    view[k] = (hist,(*span[:4],0),transfer)
                    item = item._replace(context=tuple(view))
            adjusted.append(item)
        return tuple(adjusted)

    def close(self,results):
        calls = self.pending
        prev = tuple(self.series)
        super().close(results)
        for k,old in enumerate(prev):
            if not self.interrupted[k]:
                continue
            current = self.series[k]
            if current is None or old is None:
                self.interrupted[k] = False
            elif current[0]!=old[0] or current[2]-old[2]>GAP:
                self.series[k] = (*current[:4],0)
                self.interrupted[k] = False
        if self.mode=='response':
            # Find this closed call's final alias even after another rotation
            # within the same group. Only the next group can see this change.
            for j,result in enumerate(results):
                if result.status==409:
                    name = result.after
                    for q,r in zip(calls[j+1:],results[j+1:],strict=True):
                        if q.before==name:
                            name = r.after
                    self._interrupt(self.live[name][0])
