"""One synthetic client using only the two loopback endpoints issued by fixture."""
import fixture


class Client(fixture.Service):
    def _advertise(self, pair, flag):
        reply = self.http(self.initial, 'advertise', flag)
        fixture.check(reply['status'] == 200 and set(reply['value']) == {flag})
        pair[int(flag == 's')] = reply['value'][flag]
        return [flag, reply['status']]

    def _directory(self):
        reply = self.http(self.initial, 'directory', 0)
        fixture.check(reply['status'] == 200)
        return reply['value']

    def prepare(self, op, job):
        fixture.check(job['keep'] in ('e', 's') and job['after'] in ('same', 'flip', 'both')
                      and job['retry'] == 'wait' and type(job['gap']) is bool
                      and type(job['proactive']) is bool)
        info = super().prepare(op, job)
        del info['proposal']
        self.prepared_pair = list(self.initial)
        self.observed_flag = 's' if job['keep'] == 'e' else 'e'
        observation = self._advertise(self.prepared_pair, self.observed_flag)
        # A telemetry gap hides the response without suppressing the actual request.
        info.update(target=job['target'], refresh=[] if job['gap'] else [observation])
        return info

    def step(self, slot):
        fixture.check(type(slot) is int and slot == self.slot + 1 and self.applied and 1 <= slot <= 4)
        self.slot = slot
        if slot == 1:
            self.task_pair = self.prepared_pair.copy()

        start = fixture.now()
        work_refresh = self.refresh or (slot == 1 and self.job['proactive']
                                        and self.initial != (self.port, self.route))
        if work_refresh:
            self.work_pair = self._directory()
        work = self.http(self.work_pair, 'work', slot)
        self.refresh = work['status'] != 200
        work['total'] = fixture.now() - start

        if self.part > 3:
            lookups = []
            task = dict(status='done')
        elif self.failed:
            self.task_pair = self._directory()
            lookups = ['e', 's']
            self.failed = False
            task = dict(status='renewed')
        else:
            lookups = {'same': [self.observed_flag], 'flip': [self.job['keep']],
                       'both': ['e', 's']}[self.job['after']]
            for flag in lookups:
                self._advertise(self.task_pair, flag)
            task = dict(self.http(self.task_pair, 'task', self.part), part=self.part)
            self.failed = task['status'] != 200
            if not self.failed:
                self.part += 1
        return dict(row=dict(work=work, task=task, slot=slot), lookups=lookups,
                    work_refresh=work_refresh)
