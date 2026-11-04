"""Online P0/P1 observer of the loopback fixture. It cannot read reference labels.

Measurements cover collector snapshot, waiting and evaluation on one monotonic
clock. They do NOT include independent remote sensor transport or clock sync.
The reference implementation rebuilds the prefix grid, so feature computation
can grow with trace length; feature_ms is recorded separately.
"""
from __future__ import annotations
import dataclasses
import math
import threading
import time
import numpy as np
from method import Estimator, Settings, windows, load_observation


def wait_until(cancel_event, clock, deadline):
    """Wait for the measured common clock, rechecking after early wakeups.

    Timed waits and the measurement clock need not have identical resolution.
    A timeout alone cannot certify that an observation boundary has elapsed.
    """
    while not cancel_event.is_set():
        remaining = deadline-clock()
        if remaining <= 0:
            return True
        if cancel_event.wait(max(.001, remaining)):
            return False
    return False


class OnlineObserver:
    def __init__(self, snapshot, clock, duration, models, step):
        self.snapshot,self.clock,self.duration,self.h=snapshot,clock,duration,step
        self.cancel_event=threading.Event();self.thread=None;self.error=None
        self.output={'P0':[],'P1':[]};self.feature_rows=[]
        o0=load_observation(models['base']);o1=load_observation(models['context'])
        self.estimators={
            'P0':Estimator(o0,models['A0_global'],models['A0_global'],models['b0'],
                           Settings(**models['P0_settings']),'P0'),
            'P1':Estimator(o1,models['A0_context'],models['AM_context'],models['b0_context'],
                           Settings(**models['P1_settings']),'P1')}
        self.horizon=models['P1_settings']['horizon']

    def start(self):
        self.thread=threading.Thread(target=self._guarded,name='lab02-online-observer',daemon=True)
        self.thread.start()

    def _guarded(self):
        try: self._loop()
        except BaseException as exc: self.error=exc

    def _loop(self):
        count=int(math.floor((self.duration+1e-10)/self.h))
        for k in range(count):
            boundary=(k+1)*self.h
            if not wait_until(self.cancel_event,self.clock,boundary): return
            begin=self.clock();snap=self.snapshot()
            # Do not expose w.truth, scenario, actor, client log, or credentials.
            if set(snap)&{'truth','scenario','clients','actor'}:
                raise ValueError('Ground truth leaked into observer snapshot.')
            snap['observation_end_s']=boundary
            rows=windows(snap,self.h,self.horizon)
            row=rows[k];self.feature_rows.append(row)
            feature_ms=(self.clock()-begin)*1000
            names=('P0','P1') if k%2==0 else ('P1','P0')
            for name in names:
                started=self.clock()
                out=self.estimators[name].step(row)
                # Remove simulated replay clock from a live measurement.
                out.pop('decision_replay_s',None)
                out.update({'decision_online_s':self.clock(),'evaluation_started_s':started,
                            'feature_ms':feature_ms,'scheduler_lag_ms':max(0,begin-boundary)*1000,
                            'measurement':'online_common_clock_local_fixture'})
                self.output[name].append(out)

    def finish(self):
        if self.thread:
            self.thread.join(timeout=max(10.0,self.duration))
            if self.thread.is_alive(): raise RuntimeError('Online observer did not finish.')
        if self.error: raise RuntimeError('Online observer failed') from self.error

    def cancel(self):
        self.cancel_event.set()
        if self.thread: self.thread.join(timeout=3)

    def result(self):
        return {'measurement':'online_common_clock_local_fixture','features':self.feature_rows,
                'methods':self.output,
                'limitations':['Single process; not distributed sensors.',
                               'Prefix reaggregation is not an optimized streaming implementation.']}
