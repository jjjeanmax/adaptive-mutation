"""One owned FIFO metadata writer: at most one active and one queued pair.

Jobs contain only frozen metadata and hashes of first-durable originals.
No source reads, SSH, clock samples or source capabilities are created here.
"""
from __future__ import annotations

import json
import queue
import threading
import time

from native_clock_channel_v4 import canonical, require


class NativePairRetentionWriterV4h:
    def __init__(self,retain,*,wall_ns=time.time_ns,perf_counter=time.perf_counter,sleep=time.sleep):
        self.retain=retain;self.wall_ns=wall_ns;self.perf_counter=perf_counter;self.sleep=sleep
        self._queue=queue.Queue(maxsize=1);self._lock=threading.Lock();self._wake=threading.Event()
        self._stop=False;self._exited=False;self._active=None;self._failure=None
        self._submitted=[];self._completed={};self._cancelled=[];self._events=[]
        self._thread=threading.Thread(target=self._run,name='native-H-FIFO-retention',daemon=True)
        self._thread.start()

    def _event(self,kind,query=None):
        self._events.append({'sequence':len(self._events)+1,'kind':kind,'query_index':query,
            'reference_epoch':self.wall_ns()/1e9,'monotonic_seconds':self.perf_counter()})

    def _healthy(self):
        require(self._failure is None,'H_retention_writer_failed_originals_retained')

    def submit(self,query,pair,*,deadline_monotonic):
        # Freeze the metadata before publication to the single consumer. Raw
        # capture/receipt byte buffers never live in the queue or Future.
        require(type(query)is int and 0<=query<22,'H_bounded_pair_query_required')
        raw=canonical(pair);require(len(raw)<=65536,'H_bounded_retention_metadata_required')
        while True:
            with self._lock:
                self._healthy()
                require(not self._stop and not self._exited and query==len(self._submitted),
                    'H_single_FIFO_contiguous_pair_submission_required')
                require(self.perf_counter()<=deadline_monotonic,'H_retention_backpressure_no_catchup')
                try:self._queue.put_nowait((query,raw))
                except queue.Full:pass
                else:
                    self._submitted.append(query);self._event('enqueued',query);self._wake.set();return
            remaining=deadline_monotonic-self.perf_counter()
            require(remaining>0,'H_retention_backpressure_no_catchup')
            self.sleep(min(.005,remaining))

    def _run(self):
        try:
            with self._lock:self._event('writer_started')
            while True:
                with self._lock:
                    try:query,raw=self._queue.get_nowait()
                    except queue.Empty:
                        if self._stop:break
                        job=None;self._wake.clear()
                    else:
                        self._active=query;self._event('retention_started',query);job=(query,raw)
                if job is None:self._wake.wait(.005);continue
                try:
                    result=self.retain(query,json.loads(raw))
                    require(type(result)is dict and result.get('query_index')==query,
                        'H_actual_matching_retention_completion_required')
                    with self._lock:
                        self._completed[query]=dict(result);self._active=None
                        self._event('retention_completed',query);self._queue.task_done()
                except BaseException as error:
                    with self._lock:
                        self._failure={'query_index':query,'error_type':type(error).__name__,
                            'reason':str(error)if isinstance(error,ValueError)else'H_local_metadata_retention_failed'}
                        self._active=None;self._event('retention_failed',query);self._queue.task_done()
                        # Account cancelled jobs, without fabricating entries,
                        # completion times, callbacks or successful outcomes.
                        while True:
                            try:cancelled,_=self._queue.get_nowait()
                            except queue.Empty:break
                            self._cancelled.append(cancelled);self._event('cancelled_after_failure',cancelled)
                            self._queue.task_done()
                        self._stop=True
                    break
        finally:
            with self._lock:self._exited=True;self._event('writer_exited')
            self._wake.set()

    def completed(self):
        with self._lock:
            self._healthy();return {q:dict(v)for q,v in self._completed.items()}

    def wait_completed(self,query,*,deadline_monotonic):
        while True:
            with self._lock:
                self._healthy()
                if query in self._completed:return dict(self._completed[query])
                require(not self._exited,'H_writer_exited_before_required_pair_completion')
            remaining=deadline_monotonic-self.perf_counter()
            require(remaining>0,'H_metadata_completion_deadline_exceeded')
            self.sleep(min(.005,remaining))

    def close(self,*,timeout_seconds):
        require(type(timeout_seconds)in(int,float)and timeout_seconds>=0,'H_bounded_writer_close_required')
        with self._lock:self._stop=True;self._event('close_requested')
        self._wake.set();self._thread.join(timeout=timeout_seconds)
        return not self._thread.is_alive()

    def snapshot(self):
        with self._lock:
            empty=self._queue.empty();unfinished=self._queue.unfinished_tasks
            return {'kind':'actual_native_H_owned_FIFO_writer_lifecycle','thread_ident':self._thread.ident,
                'actual_thread_exited':self._exited and not self._thread.is_alive(),
                'queue_empty':empty,'unfinished_tasks':unfinished,'active_query_index':self._active,
                'queue_capacity_pairs':1,'maximum_active_pairs':1,'submitted_queries':list(self._submitted),
                'completed_queries':list(self._completed),'completion_records':{str(q):dict(v)for q,v in self._completed.items()},
                'failure':None if self._failure is None else dict(self._failure),'cancelled_queries':list(self._cancelled),
                'events':[dict(v)for v in self._events],
                'quiescent':self._exited and not self._thread.is_alive()and empty and unfinished==0 and self._active is None}
