"""Ordinary timed work dispatcher. Public telemetry projects its live work inventory."""
import heapq
import itertools
import threading
import time

from positions import Reading


class Station:
    def __init__(self, resources):
        self.resources = resources
        self.condition = threading.Condition()
        self.items = []
        self.executing = None
        self.serial = itertools.count()
        self.closed = False
        self.runner = threading.Thread(target=self._serve)
        self.runner.start()

    def submit(self, sid, code, page_deadlines, ready=None):
        """One synchronous request whose accepted pages are run on the same real reader."""
        if code not in self.resources or not page_deadlines or sorted(page_deadlines) != list(page_deadlines):
            raise ValueError("invalid bounded file request")
        request = dict(sid=sid, code=code, done=threading.Event(), reader=None, error=None, pages=0)
        rid = next(self.serial)
        with self.condition:
            if self.closed:
                raise ValueError("closed worker")
            for i, deadline in enumerate(page_deadlines):
                heapq.heappush(self.items, (deadline, rid, i, i+1 == len(page_deadlines), request))
            self.condition.notify_all()
        if ready is not None:
            ready()
        if not request["done"].wait(timeout=8):
            raise TimeoutError("work request deadline")
        if request["error"] is not None:
            raise ValueError("ordinary I/O failed") from request["error"]
        return request["pages"]

    def _serve(self):
        while True:
            with self.condition:
                while True:
                    if not self.items:
                        if self.closed:
                            return
                        self.condition.wait()
                        continue
                    remaining = self.items[0][0] - time.monotonic_ns()
                    if remaining > 0:
                        self.condition.wait(remaining/1e9)
                        continue
                    self.executing = heapq.heappop(self.items)
                    break
                _, _, _, last, req = self.executing
            try:
                if req["reader"] is None:
                    req["reader"] = Reading(self.resources[req["code"]], req["code"] == "A")
                if req["error"] is None:
                    req["reader"].page()
                    req["pages"] += 1
            except Exception as exc:
                req["error"] = exc
            finally:
                if last and req["reader"] is not None:
                    try:
                        req["reader"].__exit__(None,None,None)
                    except Exception as exc:
                        req["error"] = exc
                with self.condition:
                    self.executing = None
                    if last:
                        req["done"].set()
                    self.condition.notify_all()

    def census(self, sid):
        """Only enumerated pending/executing items contribute. Accepted time/rid stay private."""
        with self.condition:
            inventory = list(self.items)
            if self.executing is not None:
                inventory.append(self.executing)
            grouped = {"A":{}, "B":{}}
            for _, rid, _, _, req in inventory:
                if req["sid"] == sid:
                    scoped = grouped[req["code"]]
                    scoped[rid] = scoped.get(rid,0)+1
            values = {}
            for key,field in (("A","a"),("B","b")):
                depths = grouped[key].values()
                values[field] = sum(depths)
                values[field+"_depth"] = max(depths, default=0)
            return values

    def close(self):
        with self.condition:
            self.closed=True
            self.condition.notify_all()
        self.runner.join(timeout=8)
        if self.runner.is_alive():
            raise TimeoutError("operation dispatcher did not stop")
